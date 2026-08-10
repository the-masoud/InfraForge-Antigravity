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

const (
	defaultLogRetention = 30 * 24 * time.Hour
	maxLogsPerServer    = 5000
	pruneBatch          = 500
)

func (s *Store) UpsertLogEvidence(ctx context.Context, v domain.PersistentLogEvidence) (domain.PersistentLogEvidence, error) {
	if err := domain.ValidatePersistentLogEvidence(v); err != nil {
		return v, err
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO persistent_log_evidence(server_id,source,service,signature,window_start,first_observed,last_observed,occurrence_count,severity,message,provenance,collected_at,truncated,state,created_at,updated_at)
	 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(server_id,source,service,signature,window_start) DO UPDATE SET
	 first_observed=CASE WHEN excluded.first_observed < first_observed THEN excluded.first_observed ELSE first_observed END,
	 last_observed=CASE WHEN excluded.last_observed > last_observed THEN excluded.last_observed ELSE last_observed END,
	 occurrence_count=MAX(occurrence_count,excluded.occurrence_count),
	 severity=CASE WHEN excluded.collected_at>=collected_at THEN excluded.severity ELSE severity END,
	 message=CASE WHEN excluded.collected_at>=collected_at THEN excluded.message ELSE message END,
	 collected_at=CASE WHEN excluded.collected_at > collected_at THEN excluded.collected_at ELSE collected_at END,
	 truncated=(truncated OR excluded.truncated),state='current',updated_at=excluded.updated_at`, v.ServerID, v.Source, v.Service, v.Signature, formatTime(v.WindowStart.UTC()), formatTime(v.FirstObserved.UTC()), formatTime(v.LastObserved.UTC()), v.OccurrenceCount, v.Severity, v.Message, v.Provenance, formatTime(v.CollectedAt.UTC()), v.Truncated, v.State, formatTime(now), formatTime(now))
	if err != nil {
		return v, fmt.Errorf("upsert log evidence: %w", err)
	}
	row := s.db.QueryRowContext(ctx, `SELECT id,server_id,source,service,signature,window_start,first_observed,last_observed,occurrence_count,severity,message,provenance,collected_at,truncated,state,created_at,updated_at FROM persistent_log_evidence WHERE server_id=? AND source=? AND service=? AND signature=? AND window_start=?`, v.ServerID, v.Source, v.Service, v.Signature, formatTime(v.WindowStart.UTC()))
	return scanPersistentLog(row)
}

type rowScanner interface{ Scan(...any) error }

func scanPersistentLog(row rowScanner) (domain.PersistentLogEvidence, error) {
	var v domain.PersistentLogEvidence
	var window, first, last, collected, created, updated string
	err := row.Scan(&v.ID, &v.ServerID, &v.Source, &v.Service, &v.Signature, &window, &first, &last, &v.OccurrenceCount, &v.Severity, &v.Message, &v.Provenance, &collected, &v.Truncated, &v.State, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	if err != nil {
		return v, err
	}
	v.WindowStart = parseTime(window)
	v.FirstObserved = parseTime(first)
	v.LastObserved = parseTime(last)
	v.CollectedAt = parseTime(collected)
	v.CreatedAt = parseTime(created)
	v.UpdatedAt = parseTime(updated)
	return v, domain.ValidatePersistentLogEvidence(v)
}

func (s *Store) ListLogEvidence(ctx context.Context, serverID, after int64, limit int) ([]domain.PersistentLogEvidence, bool, error) {
	if serverID < 1 {
		return nil, false, errors.New("server_id is invalid")
	}
	if limit < 1 {
		limit = 50
	}
	if limit > domain.MaxLogEvidencePage {
		limit = domain.MaxLogEvidencePage
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,server_id,source,service,signature,window_start,first_observed,last_observed,occurrence_count,severity,message,provenance,collected_at,truncated,state,created_at,updated_at FROM persistent_log_evidence WHERE server_id=? AND (?=0 OR id<?) ORDER BY id DESC LIMIT ?`, serverID, after, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := make([]domain.PersistentLogEvidence, 0, limit)
	for rows.Next() {
		v, e := scanPersistentLog(rows)
		if e != nil {
			return nil, false, e
		}
		items = append(items, v)
	}
	more := len(items) > limit
	if more {
		items = items[:limit]
	}
	return items, more, rows.Err()
}

func (s *Store) PruneLogEvidence(ctx context.Context, now time.Time) (int64, error) {
	_, _ = s.RefreshKnowledgeFreshness(ctx, now)
	cutoff := formatTime(now.UTC().Add(-defaultLogRetention))
	total := int64(0)
	res, err := s.db.ExecContext(ctx, `DELETE FROM persistent_log_evidence WHERE id IN (SELECT id FROM persistent_log_evidence WHERE last_observed<? ORDER BY last_observed,id LIMIT ?)`, cutoff, pruneBatch)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	total += n
	res, err = s.db.ExecContext(ctx, `DELETE FROM persistent_log_evidence WHERE id IN (SELECT l.id FROM persistent_log_evidence l WHERE (SELECT COUNT(*) FROM persistent_log_evidence newer WHERE newer.server_id=l.server_id AND newer.id>l.id)>=? LIMIT ?)`, maxLogsPerServer, pruneBatch)
	if err != nil {
		return total, err
	}
	n, _ = res.RowsAffected()
	return total + n, nil
}

func (s *Store) ReconcileObservedRelationships(ctx context.Context, serverID int64, producer string, observedAt time.Time, complete bool, items []domain.InfrastructureRelationship) error {
	if serverID < 1 || producer == "" || observedAt.IsZero() {
		return errors.New("relationship reconciliation identity is invalid")
	}
	if !complete {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	keys := make(map[string]bool, len(items))
	for _, v := range items {
		if v.ServerID != serverID || v.Producer != producer || v.Class != domain.RelationshipObserved {
			return errors.New("observed relationship scope mismatch")
		}
		if err := domain.ValidateInfrastructureRelationship(v); err != nil {
			return err
		}
		keys[v.StableKey] = true
		b, _ := json.Marshal(v.Evidence)
		_, err = tx.ExecContext(ctx, `INSERT INTO infrastructure_relationships(server_id,stable_key,class,source_kind,source_identifier,relationship_type,target_kind,target_identifier,producer,provenance,evidence_json,observed_at,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(server_id,stable_key) DO UPDATE SET provenance=excluded.provenance,evidence_json=excluded.evidence_json,observed_at=excluded.observed_at,state='current',updated_at=excluded.updated_at WHERE excluded.observed_at>=observed_at`, v.ServerID, v.StableKey, v.Class, v.SourceKind, v.SourceIdentifier, v.Type, v.TargetKind, v.TargetIdentifier, v.Producer, v.Provenance, string(b), formatTime(v.ObservedAt.UTC()), domain.KnowledgeCurrent, formatTime(now), formatTime(now))
		if err != nil {
			return err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT stable_key FROM infrastructure_relationships WHERE server_id=? AND class='observed' AND producer=? AND state='current' AND observed_at<=?`, serverID, producer, formatTime(observedAt.UTC()))
	if err != nil {
		return err
	}
	var remove []string
	for rows.Next() {
		var k string
		if err = rows.Scan(&k); err != nil {
			rows.Close()
			return err
		}
		if !keys[k] {
			remove = append(remove, k)
		}
	}
	rows.Close()
	for _, k := range remove {
		if _, err = tx.ExecContext(ctx, `UPDATE infrastructure_relationships SET state='removed',updated_at=? WHERE server_id=? AND stable_key=? AND observed_at<=?`, formatTime(now), serverID, k, formatTime(observedAt.UTC())); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpsertInferredRelationship(ctx context.Context, v domain.InfrastructureRelationship) (domain.InfrastructureRelationship, error) {
	if err := domain.ValidateInfrastructureRelationship(v); err != nil {
		return v, err
	}
	if v.ReasoningRunID != nil {
		var owner int64
		if err := s.db.QueryRowContext(ctx, `SELECT server_id FROM reasoning_runs WHERE id=?`, *v.ReasoningRunID).Scan(&owner); err != nil {
			return v, errors.New("inferred relationship reasoning source is unavailable")
		}
		if owner != v.ServerID {
			return v, errors.New("inferred relationship reasoning source crosses server scope")
		}
	}
	b, _ := json.Marshal(v.Evidence)
	now := time.Now().UTC()
	var run any
	if v.ReasoningRunID != nil {
		run = *v.ReasoningRunID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO infrastructure_relationships(server_id,stable_key,class,source_kind,source_identifier,relationship_type,target_kind,target_identifier,producer,provenance,evidence_json,reasoning_run_id,confidence,observed_at,expires_at,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(server_id,stable_key) DO UPDATE SET evidence_json=excluded.evidence_json,reasoning_run_id=excluded.reasoning_run_id,confidence=excluded.confidence,observed_at=excluded.observed_at,expires_at=excluded.expires_at,state='current',updated_at=excluded.updated_at WHERE excluded.observed_at>=observed_at`, v.ServerID, v.StableKey, v.Class, v.SourceKind, v.SourceIdentifier, v.Type, v.TargetKind, v.TargetIdentifier, v.Producer, v.Provenance, string(b), run, v.Confidence, formatTime(v.ObservedAt.UTC()), formatTime(v.ExpiresAt.UTC()), domain.KnowledgeCurrent, formatTime(now), formatTime(now))
	if err != nil {
		return v, err
	}
	items, _, err := s.ListRelationships(ctx, v.ServerID, 0, domain.MaxRelationshipPage, true)
	if err != nil {
		return v, err
	}
	for _, x := range items {
		if x.StableKey == v.StableKey {
			return x, nil
		}
	}
	return v, ErrNotFound
}

func scanRelationship(row rowScanner) (domain.InfrastructureRelationship, error) {
	var v domain.InfrastructureRelationship
	var evidence, observed, expires, created, updated string
	var run sql.NullInt64
	var confidence sql.NullFloat64
	err := row.Scan(&v.ID, &v.ServerID, &v.StableKey, &v.Class, &v.SourceKind, &v.SourceIdentifier, &v.Type, &v.TargetKind, &v.TargetIdentifier, &v.Producer, &v.Provenance, &evidence, &run, &confidence, &observed, &expires, &v.State, &created, &updated)
	if err != nil {
		return v, err
	}
	if err = json.Unmarshal([]byte(evidence), &v.Evidence); err != nil {
		return v, err
	}
	if run.Valid {
		v.ReasoningRunID = &run.Int64
	}
	if confidence.Valid {
		v.Confidence = &confidence.Float64
	}
	v.ObservedAt = parseTime(observed)
	v.CreatedAt = parseTime(created)
	v.UpdatedAt = parseTime(updated)
	if expires != "" {
		p := parseTime(expires)
		v.ExpiresAt = &p
	}
	return v, nil
}

func (s *Store) ListRelationships(ctx context.Context, serverID, after int64, limit int, includeRemoved bool) ([]domain.InfrastructureRelationship, bool, error) {
	if limit < 1 {
		limit = 50
	}
	if limit > domain.MaxRelationshipPage {
		limit = domain.MaxRelationshipPage
	}
	q := `SELECT id,server_id,stable_key,class,source_kind,source_identifier,relationship_type,target_kind,target_identifier,producer,provenance,evidence_json,reasoning_run_id,confidence,observed_at,COALESCE(expires_at,''),state,created_at,updated_at FROM infrastructure_relationships WHERE server_id=? AND id>?`
	args := []any{serverID, after}
	if !includeRemoved {
		q += ` AND state IN ('current','stale') AND (class='observed' OR expires_at>?)`
		args = append(args, formatTime(time.Now().UTC()))
	}
	q += ` ORDER BY id LIMIT ?`
	args = append(args, limit+1)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := make([]domain.InfrastructureRelationship, 0, limit)
	for rows.Next() {
		v, e := scanRelationship(rows)
		if e != nil {
			return nil, false, e
		}
		items = append(items, v)
	}
	more := len(items) > limit
	if more {
		items = items[:limit]
	}
	return items, more, rows.Err()
}

func (s *Store) ExpireInferredRelationships(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE infrastructure_relationships SET state='expired',updated_at=? WHERE class='inferred' AND state IN ('current','stale') AND expires_at<=?`, formatTime(now.UTC()), formatTime(now.UTC()))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) RefreshKnowledgeFreshness(ctx context.Context, now time.Time) (int64, error) {
	total := int64(0)
	statements := []struct {
		query string
		args  []any
	}{
		{`UPDATE persistent_log_evidence SET state='stale',updated_at=? WHERE state='current' AND last_observed<?`, []any{formatTime(now.UTC()), formatTime(now.UTC().Add(-24 * time.Hour))}},
		{`UPDATE infrastructure_relationships SET state='stale',updated_at=? WHERE class='observed' AND state='current' AND observed_at<?`, []any{formatTime(now.UTC()), formatTime(now.UTC().Add(-48 * time.Hour))}},
	}
	for _, statement := range statements {
		res, err := s.db.ExecContext(ctx, statement.query, statement.args...)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

func (s *Store) SaveDiscoverySchedule(ctx context.Context, v domain.DiscoverySchedule, expectedRevision int64) (domain.DiscoverySchedule, error) {
	if err := domain.ValidateDiscoverySchedule(v); err != nil {
		return v, err
	}
	now := time.Now().UTC()
	var next any
	if v.NextRunAt != nil {
		next = formatTime(v.NextRunAt.UTC())
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return v, err
	}
	defer tx.Rollback()
	var current int64
	scanErr := tx.QueryRowContext(ctx, `SELECT revision FROM discovery_schedules WHERE server_id=?`, v.ServerID).Scan(&current)
	if errors.Is(scanErr, sql.ErrNoRows) {
		if expectedRevision != 0 {
			return v, ErrConflict
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO discovery_schedules(server_id,enabled,interval_seconds,next_run_at,state,failure_code,revision,created_at,updated_at) VALUES(?,?,?,?,?,?,1,?,?)`, v.ServerID, v.Enabled, v.IntervalSeconds, next, v.State, "", formatTime(now), formatTime(now))
	} else if scanErr != nil {
		return v, scanErr
	} else {
		if current != expectedRevision {
			return v, ErrConflict
		}
		var res sql.Result
		res, err = tx.ExecContext(ctx, `UPDATE discovery_schedules SET enabled=?,interval_seconds=?,next_run_at=?,state=?,failure_code='',revision=revision+1,updated_at=? WHERE server_id=? AND revision=?`, v.Enabled, v.IntervalSeconds, next, v.State, formatTime(now), v.ServerID, expectedRevision)
		if err == nil {
			n, _ := res.RowsAffected()
			if n != 1 {
				return v, ErrConflict
			}
		}
	}
	if err != nil {
		return v, err
	}
	if err = tx.Commit(); err != nil {
		return v, err
	}
	return s.GetDiscoverySchedule(ctx, v.ServerID)
}

func scanSchedule(row rowScanner) (domain.DiscoverySchedule, error) {
	var v domain.DiscoverySchedule
	var attempted, success, next sql.NullString
	var created, updated string
	err := row.Scan(&v.ServerID, &v.Enabled, &v.IntervalSeconds, &attempted, &success, &next, &v.State, &v.FailureCode, &v.Revision, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	if err != nil {
		return v, err
	}
	if attempted.Valid {
		p := parseTime(attempted.String)
		v.LastAttemptedAt = &p
	}
	if success.Valid {
		p := parseTime(success.String)
		v.LastSuccessfulAt = &p
	}
	if next.Valid {
		p := parseTime(next.String)
		v.NextRunAt = &p
	}
	v.CreatedAt = parseTime(created)
	v.UpdatedAt = parseTime(updated)
	return v, nil
}
func (s *Store) GetDiscoverySchedule(ctx context.Context, id int64) (domain.DiscoverySchedule, error) {
	return scanSchedule(s.db.QueryRowContext(ctx, `SELECT server_id,enabled,interval_seconds,last_attempted_at,last_successful_at,next_run_at,state,failure_code,revision,created_at,updated_at FROM discovery_schedules WHERE server_id=?`, id))
}

func (s *Store) ClaimDueDiscovery(ctx context.Context, now time.Time) (domain.DiscoverySchedule, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.DiscoverySchedule{}, err
	}
	defer tx.Rollback()
	v, err := scanSchedule(tx.QueryRowContext(ctx, `SELECT server_id,enabled,interval_seconds,last_attempted_at,last_successful_at,next_run_at,state,failure_code,revision,created_at,updated_at FROM discovery_schedules WHERE enabled=1 AND next_run_at<=? AND state!='running' ORDER BY next_run_at,server_id LIMIT 1`, formatTime(now.UTC())))
	if err != nil {
		return v, err
	}
	next := now.UTC().Add(time.Duration(v.IntervalSeconds) * time.Second)
	res, err := tx.ExecContext(ctx, `UPDATE discovery_schedules SET state='running',last_attempted_at=?,next_run_at=?,failure_code='',revision=revision+1,updated_at=? WHERE server_id=? AND revision=?`, formatTime(now.UTC()), formatTime(next), formatTime(now.UTC()), v.ServerID, v.Revision)
	if err != nil {
		return v, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return v, ErrConflict
	}
	v.Revision++
	v.State = "running"
	v.LastAttemptedAt = &now
	v.NextRunAt = &next
	if err = tx.Commit(); err != nil {
		return v, err
	}
	return v, nil
}
func (s *Store) FinishScheduledDiscovery(ctx context.Context, serverID int64, success bool, code string, at time.Time) error {
	state := "scheduled"
	var successful any
	if success {
		successful = formatTime(at.UTC())
	} else {
		state = "failed"
	}
	_, err := s.db.ExecContext(ctx, `UPDATE discovery_schedules SET state=?,last_successful_at=COALESCE(?,last_successful_at),failure_code=?,revision=revision+1,updated_at=? WHERE server_id=? AND enabled=1`, state, successful, code, formatTime(at.UTC()), serverID)
	return err
}

func (s *Store) RecoverDiscoverySchedules(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE discovery_schedules SET state='scheduled',failure_code=CASE WHEN state='running' THEN 'interrupted' ELSE failure_code END,next_run_at=CASE WHEN next_run_at<? THEN ? ELSE next_run_at END,revision=revision+1,updated_at=? WHERE enabled=1 AND (state='running' OR next_run_at<?)`, formatTime(now.UTC()), formatTime(now.UTC()), formatTime(now.UTC()), formatTime(now.UTC()))
	return err
}
