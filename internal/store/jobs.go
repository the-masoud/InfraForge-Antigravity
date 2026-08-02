package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func (s *Store) SubmitJob(
	ctx context.Context,
	actor domain.Actor,
	name, jobType string,
	serverID int64,
	spec domain.JobSpec,
	trigger string,
) (domain.Job, domain.JobRun, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "job-" + strconv.FormatInt(time.Now().UTC().UnixNano(), 36)
	}
	if jobType != "health_check" && jobType != "command" {
		return domain.Job{}, domain.JobRun{}, errors.New("job type must be health_check or command")
	}
	if trigger != "manual" && trigger != "mcp" {
		trigger = "manual"
	}
	if spec.TimeoutSeconds < 1 || spec.TimeoutSeconds > 900 {
		spec.TimeoutSeconds = 60
	}
	if spec.MaxRetries < 0 || spec.MaxRetries > 3 {
		return domain.Job{}, domain.JobRun{}, errors.New("max retries must be between 0 and 3")
	}
	if spec.Risk == "" {
		spec.Risk = "read"
	}
	arguments, err := json.Marshal(spec.Arguments)
	if err != nil {
		return domain.Job{}, domain.JobRun{}, err
	}
	payload, _ := json.Marshal(spec)
	digest := sha256.Sum256(payload)
	now := formatTime(time.Now().UTC())
	var createdBy any
	if actor.Type == "user" && actor.ID != 0 {
		createdBy = actor.ID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Job{}, domain.JobRun{}, err
	}
	defer tx.Rollback()
	jobResult, err := tx.ExecContext(ctx, `
		INSERT INTO jobs(
			name, job_type, target_type, target_id, schedule_kind, timezone, enabled,
			current_version, created_by, created_at, updated_at
		) VALUES (?, ?, 'server', ?, 'manual', 'UTC', 1, 1, ?, ?, ?)`,
		name, jobType, serverID, createdBy, now, now)
	if err != nil {
		return domain.Job{}, domain.JobRun{}, err
	}
	jobID, _ := jobResult.LastInsertId()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO job_versions(
			job_id, version, executable, arguments_json, working_directory,
			timeout_seconds, max_retries, risk, target_cidrs, payload_digest, approval_id,
			created_by, created_at
		) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		jobID, spec.Executable, string(arguments), spec.WorkingDirectory, spec.TimeoutSeconds,
		spec.MaxRetries, spec.Risk, spec.TargetCIDRs, hex.EncodeToString(digest[:]),
		nullableActorID(spec.ApprovalID), createdBy, now); err != nil {
		return domain.Job{}, domain.JobRun{}, err
	}
	runResult, err := tx.ExecContext(ctx, `
		INSERT INTO job_runs(
			job_id, job_version, server_id, trigger_type, status, requested_by_type,
			requested_by_id, queued_at, retain_until
		) VALUES (?, 1, ?, ?, 'queued', ?, ?, ?, ?)`,
		jobID, serverID, trigger, actor.Type, nullableActorID(actor.ID), now,
		formatTime(time.Now().UTC().Add(30*24*time.Hour)))
	if err != nil {
		return domain.Job{}, domain.JobRun{}, err
	}
	runID, _ := runResult.LastInsertId()
	if err := tx.Commit(); err != nil {
		return domain.Job{}, domain.JobRun{}, err
	}
	job, err := s.GetJob(ctx, jobID)
	if err != nil {
		return domain.Job{}, domain.JobRun{}, err
	}
	run, err := s.GetJobRun(ctx, runID, false)
	return job, run, err
}

func (s *Store) GetJob(ctx context.Context, id int64) (domain.Job, error) {
	var item domain.Job
	var next sql.NullString
	var created, updated string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, job_type, target_type, target_id, schedule_kind, schedule_value,
			timezone, enabled, current_version, next_run_at, created_at, updated_at, revision
		FROM jobs WHERE id=?`, id).
		Scan(&item.ID, &item.Name, &item.JobType, &item.TargetType, &item.TargetID,
			&item.ScheduleKind, &item.ScheduleValue, &item.Timezone, &item.Enabled,
			&item.CurrentVersion, &next, &created, &updated, &item.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Job{}, ErrNotFound
	}
	if err != nil {
		return domain.Job{}, err
	}
	item.CreatedAt, item.UpdatedAt = parseTime(created), parseTime(updated)
	if next.Valid {
		item.NextRunAt = parseTime(next.String)
	}
	return item, nil
}

func (s *Store) ListJobs(ctx context.Context, limit int) ([]domain.Job, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM jobs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	result := make([]domain.Job, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetJob(ctx, id)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) ConfigureJobSchedule(
	ctx context.Context,
	id int64,
	kind, value, timezone string,
) (domain.Job, error) {
	if kind == "" || kind == "manual" {
		return s.GetJob(ctx, id)
	}
	if timezone == "" {
		timezone = "UTC"
	}
	next, err := nextSchedule(kind, value, timezone, time.Now().UTC())
	if err != nil {
		return domain.Job{}, err
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE jobs SET schedule_kind=?, schedule_value=?, timezone=?, next_run_at=?,
			updated_at=?, revision=revision+1 WHERE id=?`,
		kind, value, timezone, formatTime(next), formatTime(time.Now().UTC()), id)
	if err != nil {
		return domain.Job{}, err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return domain.Job{}, ErrNotFound
	}
	return s.GetJob(ctx, id)
}

func (s *Store) EnqueueDueJob(ctx context.Context, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id, serverID int64
	var version int
	var kind, value, timezone, due string
	err = tx.QueryRowContext(ctx, `
		SELECT id, target_id, current_version, schedule_kind, schedule_value, timezone, next_run_at
		FROM jobs WHERE enabled=1 AND schedule_kind<>'manual' AND next_run_at<=?
		ORDER BY next_run_at, id LIMIT 1`, formatTime(now)).
		Scan(&id, &serverID, &version, &kind, &value, &timezone, &due)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	next, err := nextSchedule(kind, value, timezone, now)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE jobs SET next_run_at=?, updated_at=? WHERE id=? AND next_run_at=?`,
		formatTime(next), formatTime(now), id, due)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ErrConflict
	}
	var risk string
	if err := tx.QueryRowContext(ctx, `
		SELECT risk FROM job_versions WHERE job_id=? AND version=?`, id, version).Scan(&risk); err != nil {
		return err
	}
	if risk != "read" {
		return errors.New("automatic schedules are limited to read-only jobs")
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO job_runs(
			job_id, job_version, server_id, trigger_type, status, requested_by_type,
			queued_at, retain_until
		) VALUES (?, ?, ?, 'schedule', 'queued', 'system', ?, ?)`,
		id, version, serverID, formatTime(now), formatTime(now.Add(30*24*time.Hour)))
	if err != nil {
		return err
	}
	return tx.Commit()
}

type ClaimedRun struct {
	Run           domain.JobRun
	Spec          domain.JobSpec
	Actor         domain.Actor
	PayloadDigest string
	ApprovalID    int64
}

func (s *Store) ClaimJobRun(ctx context.Context, owner string, lease time.Duration) (ClaimedRun, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ClaimedRun{}, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, `
		SELECT id FROM job_runs WHERE status='queued' AND cancel_requested=0
		ORDER BY id LIMIT 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ClaimedRun{}, ErrNotFound
	}
	if err != nil {
		return ClaimedRun{}, err
	}
	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, `
		UPDATE job_runs SET status='running', attempt=attempt+1, lease_owner=?,
			lease_expires_at=?, started_at=COALESCE(started_at, ?)
		WHERE id=? AND status='queued'`, owner, formatTime(now.Add(lease)), formatTime(now), id)
	if err != nil {
		return ClaimedRun{}, err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ClaimedRun{}, ErrConflict
	}
	var claimed ClaimedRun
	var arguments string
	var queued string
	var requestedID, approvalID sql.NullInt64
	err = tx.QueryRowContext(ctx, `
		SELECT r.id, r.job_id, r.job_version, r.server_id, r.trigger_type, r.status,
			r.attempt, r.queued_at, r.requested_by_type, r.requested_by_id,
			v.executable, v.arguments_json, v.working_directory,
			v.timeout_seconds, v.max_retries, v.risk, v.target_cidrs,
			v.payload_digest, v.approval_id
		FROM job_runs r JOIN job_versions v ON v.job_id=r.job_id AND v.version=r.job_version
		WHERE r.id=?`, id).
		Scan(&claimed.Run.ID, &claimed.Run.JobID, &claimed.Run.JobVersion, &claimed.Run.ServerID,
			&claimed.Run.TriggerType, &claimed.Run.Status, &claimed.Run.Attempt, &queued,
			&claimed.Actor.Type, &requestedID,
			&claimed.Spec.Executable, &arguments, &claimed.Spec.WorkingDirectory,
			&claimed.Spec.TimeoutSeconds, &claimed.Spec.MaxRetries, &claimed.Spec.Risk,
			&claimed.Spec.TargetCIDRs, &claimed.PayloadDigest, &approvalID)
	if err != nil {
		return ClaimedRun{}, err
	}
	if err := json.Unmarshal([]byte(arguments), &claimed.Spec.Arguments); err != nil {
		return ClaimedRun{}, err
	}
	claimed.Run.QueuedAt = parseTime(queued)
	if requestedID.Valid {
		claimed.Actor.ID = requestedID.Int64
	}
	if approvalID.Valid {
		claimed.ApprovalID = approvalID.Int64
	}
	if err := tx.Commit(); err != nil {
		return ClaimedRun{}, err
	}
	return claimed, nil
}

func (s *Store) FinishJobRun(
	ctx context.Context,
	id int64,
	status string,
	exitCode int,
	stdout, stderr string,
	truncated bool,
	errorCode, errorSummary string,
) error {
	stdoutCipher, err := s.vault.Encrypt(stdout)
	if err != nil {
		return err
	}
	stderrCipher, err := s.vault.Encrypt(stderr)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE job_runs SET status=?, exit_code=?, stdout_ciphertext=?, stderr_ciphertext=?,
			output_truncated=?, error_code=?, error_summary=?, finished_at=?,
			lease_owner='', lease_expires_at=NULL
		WHERE id=? AND status='running'`,
		status, exitCode, stdoutCipher, stderrCipher, truncated, truncate(errorCode, 100),
		truncate(errorSummary, 500), formatTime(time.Now().UTC()), id)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ErrConflict
	}
	return nil
}

func (s *Store) GetJobRun(ctx context.Context, id int64, includeOutput bool) (domain.JobRun, error) {
	var item domain.JobRun
	var jobID, exitCode sql.NullInt64
	var queued string
	var started, finished sql.NullString
	var stdoutCipher, stderrCipher string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, job_id, job_version, server_id, trigger_type, status, attempt, exit_code,
			output_truncated, error_code, error_summary, queued_at, started_at, finished_at,
			stdout_ciphertext, stderr_ciphertext
		FROM job_runs WHERE id=?`, id).
		Scan(&item.ID, &jobID, &item.JobVersion, &item.ServerID, &item.TriggerType, &item.Status,
			&item.Attempt, &exitCode, &item.OutputTruncated, &item.ErrorCode, &item.ErrorSummary,
			&queued, &started, &finished, &stdoutCipher, &stderrCipher)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.JobRun{}, ErrNotFound
	}
	if err != nil {
		return domain.JobRun{}, err
	}
	if jobID.Valid {
		item.JobID = jobID.Int64
	}
	if exitCode.Valid {
		item.ExitCode = int(exitCode.Int64)
	}
	item.QueuedAt = parseTime(queued)
	if started.Valid {
		item.StartedAt = parseTime(started.String)
	}
	if finished.Valid {
		item.FinishedAt = parseTime(finished.String)
	}
	if includeOutput {
		// Output is deliberately exposed only through the separate method so
		// callers must perform an explicit permission check first.
		if _, err := s.vault.Decrypt(stdoutCipher); err != nil && stdoutCipher != "" {
			return domain.JobRun{}, fmt.Errorf("decrypt job stdout: %w", err)
		}
		if _, err := s.vault.Decrypt(stderrCipher); err != nil && stderrCipher != "" {
			return domain.JobRun{}, fmt.Errorf("decrypt job stderr: %w", err)
		}
	}
	return item, nil
}

func (s *Store) JobRunOutput(ctx context.Context, id int64) (string, string, error) {
	var stdoutCipher, stderrCipher string
	if err := s.db.QueryRowContext(ctx, `
		SELECT stdout_ciphertext, stderr_ciphertext FROM job_runs WHERE id=?`, id).
		Scan(&stdoutCipher, &stderrCipher); err != nil {
		return "", "", err
	}
	stdout, err := s.vault.Decrypt(stdoutCipher)
	if err != nil && stdoutCipher != "" {
		return "", "", err
	}
	stderr, err := s.vault.Decrypt(stderrCipher)
	return stdout, stderr, err
}

func (s *Store) CancelJobRun(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE job_runs SET cancel_requested=1,
			status=CASE WHEN status='queued' THEN 'cancelled' ELSE status END,
			finished_at=CASE WHEN status='queued' THEN ? ELSE finished_at END
		WHERE id=? AND status IN ('queued','running')`, formatTime(time.Now().UTC()), id)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ErrConflict
	}
	return nil
}

func (s *Store) JobCancellationRequested(ctx context.Context, id int64) bool {
	var requested int
	_ = s.db.QueryRowContext(ctx, `SELECT cancel_requested FROM job_runs WHERE id=?`, id).Scan(&requested)
	return requested != 0
}

func (s *Store) RecoverJobRuns(ctx context.Context) error {
	// A crash after a mutating command starts leaves an unknowable remote
	// outcome, so it is never silently retried.
	_, err := s.db.ExecContext(ctx, `
		UPDATE job_runs SET status='outcome_unknown', error_code='worker_lost',
			error_summary='worker stopped while remote outcome was unknown', finished_at=?,
			lease_owner='', lease_expires_at=NULL
		WHERE status='running' AND lease_expires_at<?`,
		formatTime(time.Now().UTC()), formatTime(time.Now().UTC()))
	return err
}

func (s *Store) AcquireSchedulerLease(ctx context.Context, name, owner string, duration time.Duration) (bool, error) {
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO scheduler_leases(name, owner, expires_at, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET owner=excluded.owner,
			expires_at=excluded.expires_at, updated_at=excluded.updated_at
		WHERE scheduler_leases.owner=excluded.owner OR scheduler_leases.expires_at<?`,
		name, owner, formatTime(now.Add(duration)), formatTime(now), formatTime(now))
	if err != nil {
		return false, err
	}
	affected, _ := result.RowsAffected()
	return affected == 1, nil
}

func (s *Store) DeleteExpiredHistory(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM job_runs WHERE retain_until<?`, formatTime(time.Now().UTC()))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM monitoring_history WHERE checked_at<?`,
		formatTime(time.Now().UTC().Add(-90*24*time.Hour)))
	return err
}
