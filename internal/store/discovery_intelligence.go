package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/inventory"
)

func (s *Store) ApplyInventory(ctx context.Context, next inventory.Snapshot) (inventory.AuthoritativeResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return inventory.AuthoritativeResult{}, fmt.Errorf("begin inventory reconciliation: %w", err)
	}
	defer tx.Rollback()
	var previous *inventory.Snapshot
	var collected string
	err = tx.QueryRowContext(ctx, `SELECT collected_at FROM discovery_inventory_baselines WHERE server_id=? AND scope=? AND producer=?`,
		next.ServerID(), next.Scope(), next.Producer().Source()).Scan(&collected)
	if err == nil {
		rows, queryErr := tx.QueryContext(ctx, `SELECT identity, attributes_json FROM discovery_inventory_items WHERE server_id=? AND scope=? AND producer=? ORDER BY identity`, next.ServerID(), next.Scope(), next.Producer().Source())
		if queryErr != nil {
			return inventory.AuthoritativeResult{}, queryErr
		}
		var items []inventory.Item
		for rows.Next() {
			var identity, encoded string
			if err := rows.Scan(&identity, &encoded); err != nil {
				rows.Close()
				return inventory.AuthoritativeResult{}, err
			}
			var attrs []inventory.Attribute
			if err := json.Unmarshal([]byte(encoded), &attrs); err != nil {
				rows.Close()
				return inventory.AuthoritativeResult{}, fmt.Errorf("decode stored inventory: %w", err)
			}
			item, err := inventory.NewItem(identity, attrs)
			if err != nil {
				rows.Close()
				return inventory.AuthoritativeResult{}, err
			}
			items = append(items, item)
		}
		if err := rows.Close(); err != nil {
			return inventory.AuthoritativeResult{}, err
		}
		value, err := inventory.NewSnapshot(next.ServerID(), next.Scope(), next.Producer(), parseTime(collected), domain.DiscoveryStateAvailable, items)
		if err != nil {
			return inventory.AuthoritativeResult{}, err
		}
		previous = &value
	} else if !errors.Is(err, sql.ErrNoRows) {
		return inventory.AuthoritativeResult{}, err
	}
	plan, err := inventory.Reconcile(previous, next)
	if err != nil {
		return inventory.AuthoritativeResult{}, err
	}
	if plan.IsReplay() {
		if err := tx.Commit(); err != nil {
			return inventory.AuthoritativeResult{}, err
		}
		return plan, nil
	}
	now := formatTime(time.Now().UTC())
	_, err = tx.ExecContext(ctx, `INSERT INTO discovery_inventory_baselines(server_id,scope,producer,collected_at,created_at,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(server_id,scope,producer) DO UPDATE SET collected_at=excluded.collected_at,updated_at=excluded.updated_at`, next.ServerID(), next.Scope(), next.Producer().Source(), formatFactTime(next.CollectedAt()), now, now)
	if err != nil {
		return inventory.AuthoritativeResult{}, err
	}
	for _, item := range append(plan.Added(), updatedAfter(plan.Updated())...) {
		encoded, _ := json.Marshal(item.Attributes())
		_, err = tx.ExecContext(ctx, `INSERT INTO discovery_inventory_items(server_id,scope,producer,identity,attributes_json,collected_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(server_id,scope,producer,identity) DO UPDATE SET attributes_json=excluded.attributes_json,collected_at=excluded.collected_at,updated_at=excluded.updated_at`, next.ServerID(), next.Scope(), next.Producer().Source(), item.Identity(), string(encoded), formatFactTime(next.CollectedAt()), now, now)
		if err != nil {
			return inventory.AuthoritativeResult{}, err
		}
	}
	for _, item := range plan.Removed() {
		if _, err = tx.ExecContext(ctx, `DELETE FROM discovery_inventory_items WHERE server_id=? AND scope=? AND producer=? AND identity=?`, next.ServerID(), next.Scope(), next.Producer().Source(), item.Identity()); err != nil {
			return inventory.AuthoritativeResult{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return inventory.AuthoritativeResult{}, err
	}
	return plan, nil
}

func updatedAfter(updates []inventory.Update) []inventory.Item {
	result := make([]inventory.Item, 0, len(updates))
	for _, update := range updates {
		result = append(result, update.After())
	}
	return result
}

func (s *Store) ListInventory(ctx context.Context, serverID int64, scope domain.DiscoveryCapability, afterID int64, limit int) ([]domain.InventoryItem, bool, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,server_id,scope,producer,identity,attributes_json,collected_at FROM discovery_inventory_items WHERE server_id=? AND scope=? AND id>? ORDER BY id LIMIT ?`, serverID, scope, afterID, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var result []domain.InventoryItem
	for rows.Next() {
		var item domain.InventoryItem
		var encoded, at string
		if err := rows.Scan(&item.ID, &item.ServerID, &item.Scope, &item.Producer, &item.Identity, &encoded, &at); err != nil {
			return nil, false, err
		}
		var attributes []inventory.Attribute
		if err := json.Unmarshal([]byte(encoded), &attributes); err != nil {
			return nil, false, err
		}
		item.Attributes = make(map[string]string, len(attributes))
		for _, attribute := range attributes {
			item.Attributes[attribute.Name] = attribute.Value
		}
		item.CollectedAt = parseTime(at)
		result = append(result, item)
	}
	more := len(result) > limit
	if more {
		result = result[:limit]
	}
	return result, more, rows.Err()
}

func (s *Store) CreateDiscoveryRun(ctx context.Context, run domain.DiscoveryRun) (domain.DiscoveryRun, error) {
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `INSERT INTO discovery_runs(server_id,source,started_at,overall_outcome,system_outcome,hardware_outcome,services_outcome,packages_outcome,runtime_outcome,logs_outcome,failure_code,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, run.ServerID, run.Source, formatTime(run.StartedAt), run.OverallOutcome, run.SystemOutcome, run.HardwareOutcome, run.ServicesOutcome, run.PackagesOutcome, run.RuntimeOutcome, run.LogsOutcome, run.FailureCode, now)
	if err != nil {
		return run, err
	}
	run.ID, _ = result.LastInsertId()
	run.CreatedAt = parseTime(now)
	return run, nil
}

func (s *Store) FinishDiscoveryRun(ctx context.Context, run domain.DiscoveryRun) error {
	_, err := s.db.ExecContext(ctx, `UPDATE discovery_runs SET finished_at=?,overall_outcome=?,system_outcome=?,hardware_outcome=?,services_outcome=?,packages_outcome=?,runtime_outcome=?,logs_outcome=?,failure_code=? WHERE id=?`, formatTime(run.FinishedAt), run.OverallOutcome, run.SystemOutcome, run.HardwareOutcome, run.ServicesOutcome, run.PackagesOutcome, run.RuntimeOutcome, run.LogsOutcome, run.FailureCode, run.ID)
	return err
}

func (s *Store) LatestDiscoveryRun(ctx context.Context, serverID int64) (*domain.DiscoveryRun, error) {
	var r domain.DiscoveryRun
	var started, created string
	var finished sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT id,server_id,source,started_at,finished_at,overall_outcome,system_outcome,hardware_outcome,services_outcome,packages_outcome,runtime_outcome,logs_outcome,failure_code,created_at FROM discovery_runs WHERE server_id=? ORDER BY started_at DESC,id DESC LIMIT 1`, serverID).Scan(&r.ID, &r.ServerID, &r.Source, &started, &finished, &r.OverallOutcome, &r.SystemOutcome, &r.HardwareOutcome, &r.ServicesOutcome, &r.PackagesOutcome, &r.RuntimeOutcome, &r.LogsOutcome, &r.FailureCode, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.StartedAt = parseTime(started)
	r.CreatedAt = parseTime(created)
	if finished.Valid {
		r.FinishedAt = parseTime(finished.String)
	}
	return &r, nil
}

func (s *Store) ReplaceFindings(ctx context.Context, serverID int64, findings []domain.InfrastructureFinding) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM infrastructure_findings WHERE server_id=?`, serverID); err != nil {
		return err
	}
	now := formatTime(time.Now().UTC())
	for _, f := range findings {
		evidence, _ := json.Marshal(f.Evidence)
		if _, err = tx.ExecContext(ctx, `INSERT INTO infrastructure_findings(server_id,kind,severity,summary,explanation,recommendation,evidence_json,observed_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, serverID, f.Kind, f.Severity, f.Summary, f.Explanation, f.Recommendation, string(evidence), formatTime(f.ObservedAt), now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListFindings(ctx context.Context, serverID int64, limit int) ([]domain.InfrastructureFinding, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,server_id,kind,severity,summary,explanation,recommendation,evidence_json,observed_at,created_at FROM infrastructure_findings WHERE server_id=? ORDER BY observed_at DESC,id DESC LIMIT ?`, serverID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.InfrastructureFinding
	for rows.Next() {
		var f domain.InfrastructureFinding
		var evidence, observed, created string
		if err := rows.Scan(&f.ID, &f.ServerID, &f.Kind, &f.Severity, &f.Summary, &f.Explanation, &f.Recommendation, &evidence, &observed, &created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(evidence), &f.Evidence); err != nil {
			return nil, err
		}
		f.ObservedAt = parseTime(observed)
		f.CreatedAt = parseTime(created)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) ServerIntelligence(ctx context.Context, serverID int64, inventoryLimit int) (domain.ServerIntelligence, error) {
	server, err := s.GetServer(ctx, serverID)
	if err != nil {
		return domain.ServerIntelligence{}, err
	}
	facts, err := s.ListServerFacts(ctx, serverID)
	if err != nil {
		return domain.ServerIntelligence{}, err
	}
	services, _, err := s.ListInventory(ctx, serverID, domain.DiscoveryCapabilityServices, 0, inventoryLimit)
	if err != nil {
		return domain.ServerIntelligence{}, err
	}
	packages, _, err := s.ListInventory(ctx, serverID, domain.DiscoveryCapabilityInstalledPackages, 0, inventoryLimit)
	if err != nil {
		return domain.ServerIntelligence{}, err
	}
	run, err := s.LatestDiscoveryRun(ctx, serverID)
	if err != nil {
		return domain.ServerIntelligence{}, err
	}
	findings, err := s.ListFindings(ctx, serverID, 50)
	if err != nil {
		return domain.ServerIntelligence{}, err
	}
	logs, _, err := s.ListLogEvidence(ctx, serverID, 0, 50)
	if err != nil {
		return domain.ServerIntelligence{}, err
	}
	relationships, _, err := s.ListRelationships(ctx, serverID, 0, 100, false)
	if err != nil {
		return domain.ServerIntelligence{}, err
	}
	var schedule *domain.DiscoverySchedule
	if value, scheduleErr := s.GetDiscoverySchedule(ctx, serverID); scheduleErr == nil {
		schedule = &value
	} else if !errors.Is(scheduleErr, ErrNotFound) {
		return domain.ServerIntelligence{}, scheduleErr
	}
	return domain.ServerIntelligence{Server: server, Facts: facts, Services: services, Packages: packages, LatestRun: run, Findings: findings, LogEvidence: logs, Relationships: relationships, DiscoverySchedule: schedule, GeneratedAt: time.Now().UTC()}, nil
}

func (s *Store) ServerReasoningIntelligence(ctx context.Context, serverID int64, factLimit, inventoryLimit int) (domain.ServerIntelligence, bool, error) {
	server, err := s.GetServer(ctx, serverID)
	if err != nil {
		return domain.ServerIntelligence{}, false, err
	}
	facts, more, err := s.ListServerFactsBounded(ctx, serverID, factLimit)
	if err != nil {
		return domain.ServerIntelligence{}, false, err
	}
	services, _, err := s.ListInventory(ctx, serverID, domain.DiscoveryCapabilityServices, 0, inventoryLimit)
	if err != nil {
		return domain.ServerIntelligence{}, false, err
	}
	packages, _, err := s.ListInventory(ctx, serverID, domain.DiscoveryCapabilityInstalledPackages, 0, inventoryLimit)
	if err != nil {
		return domain.ServerIntelligence{}, false, err
	}
	run, err := s.LatestDiscoveryRun(ctx, serverID)
	if err != nil {
		return domain.ServerIntelligence{}, false, err
	}
	findings, err := s.ListFindings(ctx, serverID, 50)
	if err != nil {
		return domain.ServerIntelligence{}, false, err
	}
	return domain.ServerIntelligence{Server: server, Facts: facts, Services: services, Packages: packages, LatestRun: run, Findings: findings, GeneratedAt: time.Now().UTC()}, more, nil
}
