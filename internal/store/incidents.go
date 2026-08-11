package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func (s *Store) CreateIncident(ctx context.Context, inc domain.Incident) error {
	evidenceJSON, _ := json.Marshal(inc.Evidence)
	if evidenceJSON == nil {
		evidenceJSON = []byte("[]")
	}
	actionsJSON, _ := json.Marshal(inc.RelatedActionIDs)
	if actionsJSON == nil {
		actionsJSON = []byte("[]")
	}

	query := `
		INSERT INTO incidents (
			incident_id, server_id, resource, incident_type, severity, state, opened_at, updated_at, evidence_json, related_action_ids_json, escalation_reason, autonomous_attempt_count
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	now := time.Now().UTC()
	if inc.OpenedAt.IsZero() {
		inc.OpenedAt = now
	}
	if inc.UpdatedAt.IsZero() {
		inc.UpdatedAt = now
	}

	_, err := s.db.ExecContext(ctx, query,
		inc.IncidentID, inc.ServerID, inc.Resource, inc.IncidentType, string(inc.Severity), string(inc.State),
		inc.OpenedAt.Format(time.RFC3339), inc.UpdatedAt.Format(time.RFC3339),
		string(evidenceJSON), string(actionsJSON), inc.EscalationReason, inc.AutonomousAttemptCount,
	)
	if err != nil {
		return fmt.Errorf("create incident: %w", err)
	}
	return nil
}

func (s *Store) GetIncident(ctx context.Context, incidentID string) (domain.Incident, error) {
	query := `
		SELECT incident_id, server_id, resource, incident_type, severity, state, opened_at, updated_at, closed_at, evidence_json, related_action_ids_json, escalation_reason, autonomous_attempt_count
		FROM incidents WHERE incident_id = ?
	`
	var inc domain.Incident
	var openedStr, updatedStr string
	var closedStr, escReason sql.NullString
	var evidenceJSON, actionsJSON string
	var sev, st string

	err := s.db.QueryRowContext(ctx, query, incidentID).Scan(
		&inc.IncidentID, &inc.ServerID, &inc.Resource, &inc.IncidentType, &sev, &st,
		&openedStr, &updatedStr, &closedStr, &evidenceJSON, &actionsJSON, &escReason, &inc.AutonomousAttemptCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Incident{}, domain.ErrIncidentNotFound
		}
		return domain.Incident{}, fmt.Errorf("get incident: %w", err)
	}

	inc.Severity = domain.IncidentSeverity(sev)
	inc.State = domain.IncidentState(st)
	inc.OpenedAt, _ = time.Parse(time.RFC3339, openedStr)
	inc.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	if closedStr.Valid && closedStr.String != "" {
		t, _ := time.Parse(time.RFC3339, closedStr.String)
		inc.ClosedAt = &t
	}
	if escReason.Valid {
		inc.EscalationReason = escReason.String
	}
	_ = json.Unmarshal([]byte(evidenceJSON), &inc.Evidence)
	_ = json.Unmarshal([]byte(actionsJSON), &inc.RelatedActionIDs)

	return inc, nil
}

func (s *Store) ListIncidents(ctx context.Context, serverID int64, limit int) ([]domain.Incident, error) {
	if limit <= 0 {
		limit = 50
	}
	var query string
	var args []any

	if serverID > 0 {
		query = `
			SELECT incident_id, server_id, resource, incident_type, severity, state, opened_at, updated_at, closed_at, evidence_json, related_action_ids_json, escalation_reason, autonomous_attempt_count
			FROM incidents WHERE server_id = ? ORDER BY updated_at DESC LIMIT ?
		`
		args = append(args, serverID, limit)
	} else {
		query = `
			SELECT incident_id, server_id, resource, incident_type, severity, state, opened_at, updated_at, closed_at, evidence_json, related_action_ids_json, escalation_reason, autonomous_attempt_count
			FROM incidents ORDER BY updated_at DESC LIMIT ?
		`
		args = append(args, limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list incidents: %w", err)
	}
	defer rows.Close()

	var result []domain.Incident
	for rows.Next() {
		var inc domain.Incident
		var openedStr, updatedStr string
		var closedStr, escReason sql.NullString
		var evidenceJSON, actionsJSON string
		var sev, st string

		if err := rows.Scan(
			&inc.IncidentID, &inc.ServerID, &inc.Resource, &inc.IncidentType, &sev, &st,
			&openedStr, &updatedStr, &closedStr, &evidenceJSON, &actionsJSON, &escReason, &inc.AutonomousAttemptCount,
		); err != nil {
			return nil, fmt.Errorf("scan incident row: %w", err)
		}

		inc.Severity = domain.IncidentSeverity(sev)
		inc.State = domain.IncidentState(st)
		inc.OpenedAt, _ = time.Parse(time.RFC3339, openedStr)
		inc.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
		if closedStr.Valid && closedStr.String != "" {
			t, _ := time.Parse(time.RFC3339, closedStr.String)
			inc.ClosedAt = &t
		}
		if escReason.Valid {
			inc.EscalationReason = escReason.String
		}
		_ = json.Unmarshal([]byte(evidenceJSON), &inc.Evidence)
		_ = json.Unmarshal([]byte(actionsJSON), &inc.RelatedActionIDs)

		result = append(result, inc)
	}
	return result, nil
}

func (s *Store) UpdateIncidentState(ctx context.Context, incidentID string, state domain.IncidentState, escalationReason string) error {
	now := time.Now().UTC()
	var query string
	var args []any

	if state == domain.IncidentResolved || state == domain.IncidentClosed {
		query = `UPDATE incidents SET state = ?, escalation_reason = ?, closed_at = ?, updated_at = ? WHERE incident_id = ?`
		args = []any{string(state), escalationReason, now.Format(time.RFC3339), now.Format(time.RFC3339), incidentID}
	} else {
		query = `UPDATE incidents SET state = ?, escalation_reason = ?, updated_at = ? WHERE incident_id = ?`
		args = []any{string(state), escalationReason, now.Format(time.RFC3339), incidentID}
	}

	_, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update incident state: %w", err)
	}
	return nil
}

func (s *Store) AddIncidentTimelineEvent(ctx context.Context, event domain.TimelineEvent) error {
	query := `
		INSERT INTO incident_timeline (event_id, incident_id, event_type, summary, actor_type, details_json, timestamp)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	if event.DetailsJSON == "" {
		event.DetailsJSON = "{}"
	}

	_, err := s.db.ExecContext(ctx, query, event.EventID, event.IncidentID, event.EventType, event.Summary, event.ActorType, event.DetailsJSON, event.Timestamp.Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("add timeline event: %w", err)
	}
	return nil
}

func (s *Store) GetIncidentTimeline(ctx context.Context, incidentID string) ([]domain.TimelineEvent, error) {
	query := `
		SELECT event_id, incident_id, event_type, summary, actor_type, details_json, timestamp
		FROM incident_timeline WHERE incident_id = ? ORDER BY timestamp ASC
	`
	rows, err := s.db.QueryContext(ctx, query, incidentID)
	if err != nil {
		return nil, fmt.Errorf("get incident timeline: %w", err)
	}
	defer rows.Close()

	var events []domain.TimelineEvent
	for rows.Next() {
		var ev domain.TimelineEvent
		var tsStr string
		if err := rows.Scan(&ev.EventID, &ev.IncidentID, &ev.EventType, &ev.Summary, &ev.ActorType, &ev.DetailsJSON, &tsStr); err != nil {
			return nil, fmt.Errorf("scan timeline row: %w", err)
		}
		ev.Timestamp, _ = time.Parse(time.RFC3339, tsStr)
		events = append(events, ev)
	}
	return events, nil
}

func (s *Store) SaveAutonomousDecision(ctx context.Context, dec domain.AutonomousDecision) error {
	query := `
		INSERT INTO autonomous_decisions (decision_id, incident_id, server_id, autonomy_mode, decision_code, reason_code, reason_summary, proposed_action_type, would_execute, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	if dec.CreatedAt.IsZero() {
		dec.CreatedAt = time.Now().UTC()
	}
	wouldExecInt := 0
	if dec.WouldExecute {
		wouldExecInt = 1
	}

	_, err := s.db.ExecContext(ctx, query,
		dec.DecisionID, dec.IncidentID, dec.ServerID, string(dec.AutonomyMode), string(dec.DecisionCode),
		dec.ReasonCode, dec.ReasonSummary, dec.ProposedActionType, wouldExecInt, dec.CreatedAt.Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("save autonomous decision: %w", err)
	}
	return nil
}

func (s *Store) GetServerAutonomyMode(ctx context.Context, serverID int64) (domain.AutonomyMode, error) {
	query := `SELECT autonomy_mode FROM servers WHERE id = ?`
	var modeStr string
	err := s.db.QueryRowContext(ctx, query, serverID).Scan(&modeStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.AutonomyOff, ErrNotFound
		}
		return domain.AutonomyOff, fmt.Errorf("get server autonomy mode: %w", err)
	}
	return domain.AutonomyMode(modeStr), nil
}

func (s *Store) SetServerAutonomyMode(ctx context.Context, serverID int64, mode domain.AutonomyMode) error {
	if !mode.IsValid() {
		return fmt.Errorf("invalid autonomy mode: %s", mode)
	}
	legacyOptIn := 0
	if mode == domain.AutonomyActive || mode == domain.AutonomyShadow {
		legacyOptIn = 1
	}

	query := `UPDATE servers SET autonomy_mode = ?, autonomous_remediation_enabled = ? WHERE id = ?`
	res, err := s.db.ExecContext(ctx, query, string(mode), legacyOptIn, serverID)
	if err != nil {
		return fmt.Errorf("set server autonomy mode: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RejectActionRequest(ctx context.Context, requestID, actorID, reason string) error {
	query := `UPDATE action_requests SET status = 'rejected', rejected_by = ?, rejection_reason = ? WHERE request_id = ?`
	res, err := s.db.ExecContext(ctx, query, actorID, reason, requestID)
	if err != nil {
		return fmt.Errorf("reject action request: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrActionNotFound
	}
	return nil
}

func (s *Store) ResetServerAutonomySuspension(ctx context.Context, serverID int64) error {
	query := `UPDATE servers SET autonomy_suspended_until = NULL WHERE id = ?`
	res, err := s.db.ExecContext(ctx, query, serverID)
	if err != nil {
		return fmt.Errorf("reset autonomy suspension: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetServerAutonomySuspendedUntil(ctx context.Context, serverID int64, until time.Time) error {
	query := `UPDATE servers SET autonomy_suspended_until = ? WHERE id = ?`
	res, err := s.db.ExecContext(ctx, query, until.UTC().Format(time.RFC3339), serverID)
	if err != nil {
		return fmt.Errorf("set autonomy suspension: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetServerAutonomySuspension(ctx context.Context, serverID int64) (bool, *time.Time, error) {
	query := `SELECT autonomy_suspended_until FROM servers WHERE id = ?`
	var untilStr sql.NullString
	err := s.db.QueryRowContext(ctx, query, serverID).Scan(&untilStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil, ErrNotFound
		}
		return false, nil, fmt.Errorf("get autonomy suspension: %w", err)
	}

	if !untilStr.Valid || untilStr.String == "" {
		return false, nil, nil
	}

	until, err := time.Parse(time.RFC3339, untilStr.String)
	if err != nil {
		return false, nil, nil
	}

	if time.Now().UTC().Before(until) {
		return true, &until, nil
	}
	return false, &until, nil
}

func (s *Store) CreateMaintenanceWindow(ctx context.Context, win domain.MaintenanceWindow) error {
	query := `
		INSERT INTO maintenance_windows (window_id, server_id, name, start_time, end_time, timezone, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`
	now := time.Now().UTC()
	if win.CreatedAt.IsZero() {
		win.CreatedAt = now
	}
	enabledInt := 0
	if win.Enabled {
		enabledInt = 1
	}

	_, err := s.db.ExecContext(ctx, query,
		win.WindowID, win.ServerID, win.Name,
		win.StartTime.Format(time.RFC3339), win.EndTime.Format(time.RFC3339),
		win.Timezone, enabledInt, win.CreatedAt.Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("create maintenance window: %w", err)
	}
	return nil
}

func (s *Store) ListMaintenanceWindows(ctx context.Context, serverID int64) ([]domain.MaintenanceWindow, error) {
	var query string
	var args []any
	if serverID > 0 {
		query = `SELECT window_id, server_id, name, start_time, end_time, timezone, enabled, created_at FROM maintenance_windows WHERE server_id = ? ORDER BY start_time ASC`
		args = append(args, serverID)
	} else {
		query = `SELECT window_id, server_id, name, start_time, end_time, timezone, enabled, created_at FROM maintenance_windows ORDER BY start_time ASC`
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list maintenance windows: %w", err)
	}
	defer rows.Close()

	var list []domain.MaintenanceWindow
	for rows.Next() {
		var win domain.MaintenanceWindow
		var startStr, endStr, createdStr string
		var enabledInt int

		if err := rows.Scan(&win.WindowID, &win.ServerID, &win.Name, &startStr, &endStr, &win.Timezone, &enabledInt, &createdStr); err != nil {
			return nil, fmt.Errorf("scan maintenance window row: %w", err)
		}
		win.StartTime, _ = time.Parse(time.RFC3339, startStr)
		win.EndTime, _ = time.Parse(time.RFC3339, endStr)
		win.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		win.Enabled = enabledInt == 1
		list = append(list, win)
	}
	return list, nil
}

func (s *Store) DeleteMaintenanceWindow(ctx context.Context, windowID string) error {
	query := `DELETE FROM maintenance_windows WHERE window_id = ?`
	res, err := s.db.ExecContext(ctx, query, windowID)
	if err != nil {
		return fmt.Errorf("delete maintenance window: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) IsMaintenanceWindowActive(ctx context.Context, serverID int64) (bool, error) {
	windows, err := s.ListMaintenanceWindows(ctx, serverID)
	if err != nil {
		return false, err
	}
	if len(windows) == 0 {
		// If no specific window is configured for the server, maintenance restriction is open by default
		return true, nil
	}

	now := time.Now().UTC()
	for _, win := range windows {
		if win.Enabled && now.After(win.StartTime) && now.Before(win.EndTime) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) ListTriggerRules(ctx context.Context) ([]domain.TriggerRule, error) {
	query := `SELECT rule_id, name, incident_type, proposed_action_type, enabled, created_at FROM trigger_rules ORDER BY name ASC`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list trigger rules: %w", err)
	}
	defer rows.Close()

	var rules []domain.TriggerRule
	for rows.Next() {
		var r domain.TriggerRule
		var enabledInt int
		var createdStr string
		if err := rows.Scan(&r.RuleID, &r.Name, &r.IncidentType, &r.ProposedActionType, &enabledInt, &createdStr); err != nil {
			return nil, fmt.Errorf("scan trigger rule row: %w", err)
		}
		r.Enabled = enabledInt == 1
		r.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		rules = append(rules, r)
	}
	return rules, nil
}

func (s *Store) CreateTriggerRule(ctx context.Context, rule domain.TriggerRule) error {
	query := `INSERT INTO trigger_rules (rule_id, name, incident_type, proposed_action_type, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)`
	now := time.Now().UTC()
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = now
	}
	enabledInt := 0
	if rule.Enabled {
		enabledInt = 1
	}

	_, err := s.db.ExecContext(ctx, query, rule.RuleID, rule.Name, rule.IncidentType, rule.ProposedActionType, enabledInt, rule.CreatedAt.Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("create trigger rule: %w", err)
	}
	return nil
}

func (s *Store) UpdateTriggerRule(ctx context.Context, rule domain.TriggerRule) error {
	query := `UPDATE trigger_rules SET name = ?, incident_type = ?, proposed_action_type = ?, enabled = ? WHERE rule_id = ?`
	enabledInt := 0
	if rule.Enabled {
		enabledInt = 1
	}
	res, err := s.db.ExecContext(ctx, query, rule.Name, rule.IncidentType, rule.ProposedActionType, enabledInt, rule.RuleID)
	if err != nil {
		return fmt.Errorf("update trigger rule: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteTriggerRule(ctx context.Context, ruleID string) error {
	query := `DELETE FROM trigger_rules WHERE rule_id = ?`
	res, err := s.db.ExecContext(ctx, query, ruleID)
	if err != nil {
		return fmt.Errorf("delete trigger rule: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
