package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func (s *Store) CreateReasoningRun(ctx context.Context, run domain.ReasoningRun) (domain.ReasoningRun, error) {
	if err := domain.ValidateReasoningRun(run); err != nil {
		return domain.ReasoningRun{}, err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO reasoning_runs(server_id,requester,objective,provider,status,context_digest,result_json,error_code,error_summary,started_at,completed_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, run.ServerID, run.Requester, run.Objective, run.Provider, run.Status, run.ContextDigest, optionalText(run.ResultJSON), optionalText(run.ErrorCode), optionalText(run.ErrorSummary), formatTime(run.StartedAt), reasoningNullableTime(run.CompletedAt), formatTime(run.StartedAt))
	if err != nil {
		return domain.ReasoningRun{}, err
	}
	run.ID, err = result.LastInsertId()
	if err != nil {
		return domain.ReasoningRun{}, err
	}
	return s.GetReasoningRun(ctx, run.ID)
}

func (s *Store) CompleteReasoningRun(ctx context.Context, run domain.ReasoningRun) (domain.ReasoningRun, error) {
	if run.ID < 1 || run.Status == "running" {
		return domain.ReasoningRun{}, errors.New("completed reasoning run is invalid")
	}
	if err := domain.ValidateReasoningRun(run); err != nil {
		return domain.ReasoningRun{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ReasoningRun{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE reasoning_runs SET status=?,result_json=?,error_code=?,error_summary=?,completed_at=? WHERE id=? AND server_id=? AND status='running'`, run.Status, optionalText(run.ResultJSON), optionalText(run.ErrorCode), optionalText(run.ErrorSummary), reasoningNullableTime(run.CompletedAt), run.ID, run.ServerID)
	if err != nil {
		return domain.ReasoningRun{}, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return domain.ReasoningRun{}, errors.New("reasoning run is no longer running")
	}
	for index, evidence := range run.Evidence {
		if _, err := tx.ExecContext(ctx, `INSERT INTO reasoning_run_evidence(run_id,ordinal,kind,reference,summary) VALUES(?,?,?,?,?)`, run.ID, index, evidence.Kind, evidence.Reference, evidence.Summary); err != nil {
			return domain.ReasoningRun{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return domain.ReasoningRun{}, err
	}
	return s.GetReasoningRun(ctx, run.ID)
}

func (s *Store) GetReasoningRun(ctx context.Context, id int64) (domain.ReasoningRun, error) {
	if id < 1 {
		return domain.ReasoningRun{}, errors.New("reasoning run ID is invalid")
	}
	run, err := scanReasoningRun(s.db.QueryRowContext(ctx, reasoningRunSelect+` WHERE id=?`, id))
	if err != nil {
		return run, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT kind,reference,summary FROM reasoning_run_evidence WHERE run_id=? ORDER BY ordinal`, id)
	if err != nil {
		return run, err
	}
	defer rows.Close()
	for rows.Next() {
		var evidence domain.EvidenceReference
		if err := rows.Scan(&evidence.Kind, &evidence.Reference, &evidence.Summary); err != nil {
			return run, err
		}
		run.Evidence = append(run.Evidence, evidence)
	}
	return run, rows.Err()
}

func (s *Store) ListReasoningRuns(ctx context.Context, serverID, beforeID int64, limit int) ([]domain.ReasoningRun, error) {
	if serverID < 1 || limit < 1 || limit > 100 {
		return nil, errors.New("reasoning history query is invalid")
	}
	rows, err := s.db.QueryContext(ctx, reasoningRunSelect+` WHERE server_id=? AND (?=0 OR id<?) ORDER BY id DESC LIMIT ?`, serverID, beforeID, beforeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]domain.ReasoningRun, 0)
	for rows.Next() {
		run, scanErr := scanReasoningRun(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, run)
	}
	return result, rows.Err()
}

const reasoningRunSelect = `SELECT id,server_id,requester,objective,provider,status,context_digest,result_json,error_code,error_summary,started_at,completed_at,created_at FROM reasoning_runs`

type reasoningScanner interface{ Scan(...any) error }

func scanReasoningRun(scanner reasoningScanner) (domain.ReasoningRun, error) {
	var run domain.ReasoningRun
	var result, code, summary, completed sql.NullString
	var started, created string
	err := scanner.Scan(&run.ID, &run.ServerID, &run.Requester, &run.Objective, &run.Provider, &run.Status, &run.ContextDigest, &result, &code, &summary, &started, &completed, &created)
	if err != nil {
		return run, err
	}
	run.ResultJSON, run.ErrorCode, run.ErrorSummary = result.String, code.String, summary.String
	run.StartedAt, run.CreatedAt = parseTime(started), parseTime(created)
	if completed.Valid {
		value := parseTime(completed.String)
		run.CompletedAt = &value
	}
	return run, nil
}

func reasoningNullableTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return formatTime(value.UTC())
}
func optionalText(value string) any {
	if value == "" {
		return nil
	}
	return value
}
