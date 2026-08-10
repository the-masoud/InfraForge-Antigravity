package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type AlertRule struct {
	ID           int64   `json:"id"`
	Name         string  `json:"name"`
	MonitorID    int64   `json:"monitorId,omitempty"`
	Kind         string  `json:"kind"`
	Threshold    float64 `json:"threshold,omitempty"`
	FailureCount int     `json:"failureCount"`
	Enabled      bool    `json:"enabled"`
}

type WebhookDelivery struct {
	Webhook domain.Webhook
	Secret  string
}

func (s *Store) CreateAlertRule(ctx context.Context, item AlertRule) (AlertRule, error) {
	if item.Name == "" || item.Kind == "" {
		return AlertRule{}, errors.New("alert rule name and kind are required")
	}
	if item.FailureCount < 1 {
		item.FailureCount = 1
	}
	item.Enabled = true
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_rules(name, monitor_id, kind, threshold, failure_count, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 1, ?, ?)`, item.Name, nullableActorID(item.MonitorID), item.Kind,
		item.Threshold, item.FailureCount, now, now)
	if err != nil {
		return AlertRule{}, err
	}
	item.ID, _ = result.LastInsertId()
	return item, nil
}

func (s *Store) UpdateAlertRule(ctx context.Context, id int64, item AlertRule) (AlertRule, error) {
	if id < 1 || strings.TrimSpace(item.Name) == "" || strings.TrimSpace(item.Kind) == "" || item.FailureCount < 1 {
		return AlertRule{}, errors.New("valid alert rule fields are required")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE alert_rules SET name=?,monitor_id=?,kind=?,threshold=?,failure_count=?,enabled=?,updated_at=? WHERE id=?`, strings.TrimSpace(item.Name), nullableActorID(item.MonitorID), item.Kind, item.Threshold, item.FailureCount, item.Enabled, formatTime(time.Now().UTC()), id)
	if err != nil {
		return AlertRule{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return AlertRule{}, ErrNotFound
	}
	item.ID = id
	return item, nil
}

func (s *Store) DeleteAlertRule(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM alert_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateWebhook(ctx context.Context, name, endpoint, secret string) (domain.Webhook, error) {
	return s.CreateAlertDestination(ctx, name, "generic", endpoint, secret)
}

func (s *Store) CreateAlertDestination(ctx context.Context, name, destinationType, endpoint, secret string) (domain.Webhook, error) {
	if destinationType == "" {
		destinationType = "generic"
	}
	if destinationType != "generic" && destinationType != "slack" {
		return domain.Webhook{}, errors.New("destination type must be generic or slack")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" ||
		(parsed.Scheme != "https" && !(parsed.Scheme == "http" && webhookLoopback(parsed.Hostname()))) {
		return domain.Webhook{}, errors.New("webhook URL requires HTTPS except for loopback testing")
	}
	if len(secret) < 32 {
		return domain.Webhook{}, errors.New("webhook signing secret must contain at least 32 characters")
	}
	ciphertext, err := s.vault.Encrypt(secret)
	if err != nil {
		return domain.Webhook{}, err
	}
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO webhook_endpoints(name, url, secret_ciphertext, enabled, created_at, updated_at, destination_type)
		VALUES (?, ?, ?, 1, ?, ?, ?)`, name, endpoint, ciphertext, now, now, destinationType)
	if err != nil {
		return domain.Webhook{}, err
	}
	id, _ := result.LastInsertId()
	return domain.Webhook{ID: id, Name: name, Type: destinationType, URL: endpoint, Enabled: true, CreatedAt: parseTime(now), Revision: 1}, nil
}

func (s *Store) ListWebhooks(ctx context.Context, limit int) ([]domain.Webhook, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,destination_type,url,enabled,created_at,revision FROM webhook_endpoints ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []domain.Webhook
	for rows.Next() {
		var item domain.Webhook
		var created string
		if err := rows.Scan(&item.ID, &item.Name, &item.Type, &item.URL, &item.Enabled, &created, &item.Revision); err != nil {
			return nil, err
		}
		item.CreatedAt = parseTime(created)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListWebhooksPage(ctx context.Context, cursor int64, limit int) ([]domain.Webhook, bool, error) {
	ids, more, err := descendingPageIDs(ctx, s.db, "webhook_endpoints", "1=1", nil, cursor, limit)
	if err != nil {
		return nil, false, err
	}
	items := make([]domain.Webhook, 0, len(ids))
	for _, id := range ids {
		var item domain.Webhook
		var created string
		if err := s.db.QueryRowContext(ctx, `SELECT id,name,destination_type,url,enabled,created_at,revision FROM webhook_endpoints WHERE id=?`, id).Scan(&item.ID, &item.Name, &item.Type, &item.URL, &item.Enabled, &created, &item.Revision); err != nil {
			return nil, false, err
		}
		item.CreatedAt = parseTime(created)
		items = append(items, item)
	}
	return items, more, nil
}

func (s *Store) UpdateAlertDestination(ctx context.Context, id, revision int64, name, destinationType, endpoint, secret string, enabled bool) (domain.Webhook, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && !(parsed.Scheme == "http" && webhookLoopback(parsed.Hostname()))) {
		return domain.Webhook{}, errors.New("webhook URL requires HTTPS except for loopback testing")
	}
	if destinationType != "generic" && destinationType != "slack" {
		return domain.Webhook{}, errors.New("destination type must be generic or slack")
	}
	var cipher string
	if secret == "" {
		if err := s.db.QueryRowContext(ctx, `SELECT secret_ciphertext FROM webhook_endpoints WHERE id=?`, id).Scan(&cipher); err != nil {
			return domain.Webhook{}, err
		}
	} else {
		if len(secret) < 32 {
			return domain.Webhook{}, errors.New("webhook signing secret must contain at least 32 characters")
		}
		cipher, err = s.vault.Encrypt(secret)
		if err != nil {
			return domain.Webhook{}, err
		}
	}
	result, err := s.db.ExecContext(ctx, `UPDATE webhook_endpoints SET name=?,destination_type=?,url=?,secret_ciphertext=?,enabled=?,updated_at=?,revision=revision+1 WHERE id=? AND revision=?`, strings.TrimSpace(name), destinationType, endpoint, cipher, enabled, formatTime(time.Now().UTC()), id, revision)
	if err != nil {
		return domain.Webhook{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return domain.Webhook{}, ErrConflict
	}
	items, _, err := s.ListWebhooksPage(ctx, id+1, 1)
	if err != nil || len(items) != 1 || items[0].ID != id {
		// Cursor helpers are descending and unsuitable for exact reload.
		var item domain.Webhook
		var created string
		err = s.db.QueryRowContext(ctx, `SELECT id,name,destination_type,url,enabled,created_at,revision FROM webhook_endpoints WHERE id=?`, id).Scan(&item.ID, &item.Name, &item.Type, &item.URL, &item.Enabled, &created, &item.Revision)
		item.CreatedAt = parseTime(created)
		return item, err
	}
	return items[0], nil
}

func (s *Store) DeleteWebhook(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM webhook_endpoints WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListAlertRules(ctx context.Context, limit int) ([]AlertRule, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,COALESCE(monitor_id,0),kind,COALESCE(threshold,0),failure_count,enabled FROM alert_rules ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []AlertRule
	for rows.Next() {
		var item AlertRule
		if err := rows.Scan(&item.ID, &item.Name, &item.MonitorID, &item.Kind, &item.Threshold, &item.FailureCount, &item.Enabled); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListAlertRulesPage(ctx context.Context, cursor int64, limit int) ([]AlertRule, bool, error) {
	limit = boundedPageLimit(limit)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id,name,COALESCE(monitor_id,0),kind,COALESCE(threshold,0),failure_count,enabled
		FROM alert_rules
		WHERE (?=0 OR id<?)
		ORDER BY id DESC
		LIMIT ?`, cursor, cursor, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := make([]AlertRule, 0, limit+1)
	for rows.Next() {
		var item AlertRule
		if err := rows.Scan(&item.ID, &item.Name, &item.MonitorID, &item.Kind, &item.Threshold, &item.FailureCount, &item.Enabled); err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(items) > limit
	if more {
		items = items[:limit]
	}
	return items, more, nil
}

func (s *Store) ListAlerts(ctx context.Context, limit int) ([]domain.Alert, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, rule_id, monitor_id, server_id, dedupe_key, state, summary, status,
			delivery_attempts, created_at, resolved_at
		FROM alert_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.Alert
	for rows.Next() {
		var item domain.Alert
		var ruleID, monitorID, serverID sql.NullInt64
		var created string
		var resolved sql.NullString
		if err := rows.Scan(&item.ID, &ruleID, &monitorID, &serverID, &item.DedupeKey,
			&item.State, &item.Summary, &item.Status, &item.DeliveryAttempts,
			&created, &resolved); err != nil {
			return nil, err
		}
		if ruleID.Valid {
			item.RuleID = ruleID.Int64
		}
		if monitorID.Valid {
			item.MonitorID = monitorID.Int64
		}
		if serverID.Valid {
			item.ServerID = serverID.Int64
		}
		item.CreatedAt = parseTime(created)
		if resolved.Valid {
			item.ResolvedAt = parseTime(resolved.String)
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) ListAlertsPage(ctx context.Context, cursor int64, limit int) ([]domain.Alert, bool, error) {
	ids, more, err := descendingPageIDs(ctx, s.db, "alert_events", "1=1", nil, cursor, limit)
	if err != nil {
		return nil, false, err
	}
	items := make([]domain.Alert, 0, len(ids))
	for _, id := range ids {
		var item domain.Alert
		var ruleID, monitorID, serverID sql.NullInt64
		var created string
		var resolved sql.NullString
		err := s.db.QueryRowContext(ctx, `SELECT id,rule_id,monitor_id,server_id,dedupe_key,state,summary,status,delivery_attempts,created_at,resolved_at FROM alert_events WHERE id=?`, id).Scan(&item.ID, &ruleID, &monitorID, &serverID, &item.DedupeKey, &item.State, &item.Summary, &item.Status, &item.DeliveryAttempts, &created, &resolved)
		if err != nil {
			return nil, false, err
		}
		if ruleID.Valid {
			item.RuleID = ruleID.Int64
		}
		if monitorID.Valid {
			item.MonitorID = monitorID.Int64
		}
		if serverID.Valid {
			item.ServerID = serverID.Int64
		}
		item.CreatedAt = parseTime(created)
		if resolved.Valid {
			item.ResolvedAt = parseTime(resolved.String)
		}
		items = append(items, item)
	}
	return items, more, nil
}

func (s *Store) PendingAlert(ctx context.Context) (domain.Alert, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `
		SELECT id FROM alert_events
		WHERE status='open' AND (next_delivery_at IS NULL OR next_delivery_at<=?)
		ORDER BY id LIMIT 1`, formatTime(time.Now().UTC())).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Alert{}, ErrNotFound
	}
	if err != nil {
		return domain.Alert{}, err
	}
	items, err := s.ListAlerts(ctx, 200)
	if err != nil {
		return domain.Alert{}, err
	}
	for _, item := range items {
		if item.ID == id {
			return item, nil
		}
	}
	return domain.Alert{}, ErrNotFound
}

func (s *Store) AlertWebhooks(ctx context.Context) ([]WebhookDelivery, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, destination_type, url, secret_ciphertext, enabled, created_at
		FROM webhook_endpoints WHERE enabled=1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []WebhookDelivery
	for rows.Next() {
		var item WebhookDelivery
		var ciphertext, created string
		if err := rows.Scan(&item.Webhook.ID, &item.Webhook.Name, &item.Webhook.Type, &item.Webhook.URL,
			&ciphertext, &item.Webhook.Enabled, &created); err != nil {
			return nil, err
		}
		item.Webhook.CreatedAt = parseTime(created)
		item.Secret, err = s.vault.Decrypt(ciphertext)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) RecordAlertDelivery(ctx context.Context, id int64, succeeded bool) error {
	if succeeded {
		_, err := s.db.ExecContext(ctx, `
			UPDATE alert_events SET delivery_attempts=delivery_attempts+1,
				next_delivery_at=? WHERE id=?`, formatTime(time.Now().UTC().Add(100*365*24*time.Hour)), id)
		return err
	}
	var attempts int
	if err := s.db.QueryRowContext(ctx, `SELECT delivery_attempts FROM alert_events WHERE id=?`, id).Scan(&attempts); err != nil {
		return err
	}
	delay := time.Minute * time.Duration(1<<min(attempts, 8))
	_, err := s.db.ExecContext(ctx, `
		UPDATE alert_events SET delivery_attempts=delivery_attempts+1, next_delivery_at=?
		WHERE id=?`, formatTime(time.Now().UTC().Add(delay)), id)
	return err
}

func (s *Store) evaluateAlerts(ctx context.Context, point domain.MonitoringPoint, oldState string, failures int) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, kind, threshold, failure_count FROM alert_rules
		WHERE enabled=1 AND (monitor_id IS NULL OR monitor_id=?)`, point.MonitorID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var kind string
		var threshold sql.NullFloat64
		var failureCount int
		if err := rows.Scan(&id, &kind, &threshold, &failureCount); err != nil {
			return err
		}
		triggered := kind == "state_change" && oldState != "" && oldState != point.State ||
			kind == "latency" && threshold.Valid && float64(point.LatencyMS) >= threshold.Float64 ||
			kind == "disk" && threshold.Valid && point.DiskPercent >= threshold.Float64 ||
			kind == "failures" && failures >= failureCount
		if !triggered {
			continue
		}
		dedupe := fmt.Sprintf("%d:%d:%s", id, point.ServerID, point.State)
		summary := fmt.Sprintf("%s alert for server %d: state=%s latency=%dms disk=%.1f%% failures=%d",
			kind, point.ServerID, point.State, point.LatencyMS, point.DiskPercent, failures)
		_, err := s.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO alert_events(
				rule_id, monitor_id, server_id, dedupe_key, state, summary, status, created_at
			) VALUES (?, ?, ?, ?, ?, ?, 'open', ?)`,
			id, nullableActorID(point.MonitorID), point.ServerID, dedupe, point.State,
			truncate(summary, 500), formatTime(time.Now().UTC()))
		if err != nil {
			return err
		}
	}
	return rows.Err()
}

func webhookLoopback(host string) bool {
	address := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || address != nil && address.IsLoopback()
}
