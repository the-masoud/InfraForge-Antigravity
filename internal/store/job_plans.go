package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

const maxJobPlanTargets = 100

func (s *Store) SubmitJobPlan(ctx context.Context, actor domain.Actor, plan domain.JobPlan, trigger string) (domain.Job, []domain.JobRun, error) {
	if plan.TargetType == "" {
		plan.TargetType = "server"
	}
	if plan.TargetType != "server" && plan.TargetType != "group" {
		return domain.Job{}, nil, errors.New("target type must be server or group")
	}
	if plan.TargetID < 1 {
		return domain.Job{}, nil, errors.New("target is required")
	}
	if plan.JobType != "health_check" && plan.JobType != "command" {
		return domain.Job{}, nil, errors.New("job type must be health_check or command")
	}
	if plan.ScheduleKind == "" {
		plan.ScheduleKind = "manual"
	}
	if err := ValidateSchedule(plan.ScheduleKind, plan.ScheduleValue, plan.Timezone); err != nil {
		return domain.Job{}, nil, err
	}
	if plan.Timezone == "" {
		plan.Timezone = "UTC"
	}
	if plan.Controls.BatchSize < 1 {
		plan.Controls.BatchSize = 1
	}
	if plan.Controls.BatchSize > 100 || plan.Controls.CanaryCount < 0 {
		return domain.Job{}, nil, errors.New("invalid batch or canary controls")
	}
	if plan.Spec.Risk == "" {
		plan.Spec.Risk = "change"
	}
	if plan.JobType == "health_check" {
		plan.Spec.Risk = "read"
	}
	if plan.Spec.TimeoutSeconds < 1 || plan.Spec.TimeoutSeconds > 900 {
		plan.Spec.TimeoutSeconds = 60
	}
	if plan.Spec.MaxRetries < 0 || plan.Spec.MaxRetries > 3 {
		return domain.Job{}, nil, errors.New("max retries must be between 0 and 3")
	}
	targets, err := s.resolveJobPlanTargets(ctx, plan.TargetType, plan.TargetID)
	if err != nil {
		return domain.Job{}, nil, err
	}
	if len(targets) == 0 || len(targets) > maxJobPlanTargets {
		return domain.Job{}, nil, errors.New("job target snapshot must contain between 1 and 100 servers")
	}
	if plan.Controls.CanaryCount > len(targets) {
		return domain.Job{}, nil, errors.New("canary count exceeds target count")
	}
	if plan.ScheduleKind != "manual" && plan.Spec.Risk != "read" {
		if plan.TargetType != "server" {
			return domain.Job{}, nil, errors.New("scheduled mutations currently require one explicit server target")
		}
		approval, err := s.GetApproval(ctx, plan.ApprovalID)
		if err != nil || approval.Status != "approved" || approval.PayloadDigest != plan.ApprovalDigest || approval.ServerScope != strconv.FormatInt(plan.TargetID, 10) || !approval.ExpiresAt.After(time.Now().UTC()) || approval.MaxRuns <= approval.UsedRuns {
			return domain.Job{}, nil, errors.New("scheduled mutation requires a valid bounded approval")
		}
		plan.Controls.ApprovedUntil = approval.ExpiresAt
		plan.Controls.ApprovedMaxRuns = approval.MaxRuns - approval.UsedRuns
	}
	arguments, err := json.Marshal(plan.Spec.Arguments)
	if err != nil {
		return domain.Job{}, nil, err
	}
	payload, _ := json.Marshal(struct {
		Plan    domain.JobPlan
		Targets []int64
	}{plan, targets})
	digest := sha256.Sum256(payload)
	now := time.Now().UTC()
	nowText := formatTime(now)
	name := strings.TrimSpace(plan.Name)
	if name == "" {
		name = "job-" + strconv.FormatInt(now.UnixNano(), 36)
	}
	var createdBy any
	if actor.Type == "user" && actor.ID > 0 {
		createdBy = actor.ID
	}
	var next any
	if plan.ScheduleKind != "manual" {
		value, err := nextSchedule(plan.ScheduleKind, plan.ScheduleValue, plan.Timezone, now)
		if err != nil {
			return domain.Job{}, nil, err
		}
		next = formatTime(value)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Job{}, nil, err
	}
	defer tx.Rollback()
	jobResult, err := tx.ExecContext(ctx, `INSERT INTO jobs(name,job_type,target_type,target_id,schedule_kind,schedule_value,timezone,enabled,current_version,next_run_at,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,1,?,?,?,?)`, name, plan.JobType, plan.TargetType, plan.TargetID, plan.ScheduleKind, plan.ScheduleValue, plan.Timezone, true, next, createdBy, nowText, nowText)
	if err != nil {
		return domain.Job{}, nil, err
	}
	jobID, _ := jobResult.LastInsertId()
	var approvedUntil any
	if !plan.Controls.ApprovedUntil.IsZero() {
		approvedUntil = formatTime(plan.Controls.ApprovedUntil)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO job_versions(job_id,version,executable,arguments_json,working_directory,timeout_seconds,max_retries,risk,target_cidrs,payload_digest,approval_id,created_by,created_at,approved_until,approval_digest,approved_max_runs,canary_count,batch_size,stop_on_failure) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, jobID, 1, plan.Spec.Executable, string(arguments), plan.Spec.WorkingDirectory, plan.Spec.TimeoutSeconds, plan.Spec.MaxRetries, plan.Spec.Risk, plan.Spec.TargetCIDRs, hex.EncodeToString(digest[:]), nullableActorID(plan.ApprovalID), createdBy, nowText, approvedUntil, plan.ApprovalDigest, plan.Controls.ApprovedMaxRuns, plan.Controls.CanaryCount, plan.Controls.BatchSize, plan.Controls.StopOnFailure)
	if err != nil {
		return domain.Job{}, nil, err
	}
	for ordinal, serverID := range targets {
		batch := jobTargetBatch(ordinal, plan.Controls.CanaryCount, plan.Controls.BatchSize)
		if _, err := tx.ExecContext(ctx, `INSERT INTO job_version_targets(job_id,job_version,server_id,ordinal,batch_number) VALUES(?,1,?,?,?)`, jobID, serverID, ordinal, batch); err != nil {
			return domain.Job{}, nil, err
		}
	}
	executionKey := fmt.Sprintf("job:%d:v1:%d", jobID, now.UnixNano())
	runs := make([]domain.JobRun, 0, len(targets))
	if plan.ScheduleKind == "manual" {
		for ordinal, serverID := range targets {
			result, err := tx.ExecContext(ctx, `INSERT INTO job_runs(job_id,job_version,server_id,trigger_type,status,requested_by_type,requested_by_id,queued_at,retain_until,execution_key) VALUES(?,1,?,?, 'queued',?,?,?,?,?)`, jobID, serverID, trigger, actor.Type, nullableActorID(actor.ID), nowText, formatTime(now.Add(30*24*time.Hour)), executionKey)
			if err != nil {
				return domain.Job{}, nil, err
			}
			runID, _ := result.LastInsertId()
			if _, err := tx.ExecContext(ctx, `INSERT INTO job_run_targets(run_id,server_id,ordinal,batch_number) VALUES(?,?,?,?)`, runID, serverID, ordinal, jobTargetBatch(ordinal, plan.Controls.CanaryCount, plan.Controls.BatchSize)); err != nil {
				return domain.Job{}, nil, err
			}
			runs = append(runs, domain.JobRun{ID: runID, JobID: jobID, JobVersion: 1, ServerID: serverID, TriggerType: trigger, Status: "queued", QueuedAt: now})
		}
	}
	if err := tx.Commit(); err != nil {
		return domain.Job{}, nil, err
	}
	job, err := s.GetJob(ctx, jobID)
	return job, runs, err
}

func (s *Store) resolveJobPlanTargets(ctx context.Context, targetType string, targetID int64) ([]int64, error) {
	if targetType == "server" {
		var id int64
		err := s.db.QueryRowContext(ctx, `SELECT id FROM servers WHERE id=? AND archived_at IS NULL AND enabled=1`, targetID).Scan(&id)
		if err != nil {
			return nil, ErrNotFound
		}
		return []int64{id}, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT s.id FROM server_group_members m JOIN servers s ON s.id=m.server_id WHERE m.group_id=? AND s.archived_at IS NULL AND s.enabled=1 ORDER BY s.id`, targetID)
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
	return ids, rows.Err()
}
func jobTargetBatch(ordinal, canary, batchSize int) int {
	if canary > 0 {
		if ordinal < canary {
			return 0
		}
		return 1 + (ordinal-canary)/batchSize
	}
	return ordinal / batchSize
}

func (s *Store) CreateJobVersion(ctx context.Context, jobID, expectedRevision int64, spec domain.JobSpec, controls domain.JobVersionControls, approvalID int64, approvalDigest string) (domain.Job, error) {
	if jobID < 1 || expectedRevision < 1 {
		return domain.Job{}, errors.New("job and revision are required")
	}
	if controls.BatchSize < 1 {
		controls.BatchSize = 1
	}
	if controls.BatchSize > 100 || controls.CanaryCount < 0 {
		return domain.Job{}, errors.New("invalid batch or canary controls")
	}
	if spec.TimeoutSeconds < 1 || spec.TimeoutSeconds > 900 {
		return domain.Job{}, errors.New("timeout must be between 1 and 900 seconds")
	}
	if spec.MaxRetries < 0 || spec.MaxRetries > 3 {
		return domain.Job{}, errors.New("max retries must be between 0 and 3")
	}
	if spec.Risk != "read" && spec.Risk != "change" && spec.Risk != "destructive" {
		return domain.Job{}, errors.New("risk must be read, change, or destructive")
	}
	arguments, err := json.Marshal(spec.Arguments)
	if err != nil {
		return domain.Job{}, err
	}
	payload, _ := json.Marshal(struct {
		Spec     domain.JobSpec
		Controls domain.JobVersionControls
	}{spec, controls})
	digest := sha256.Sum256(payload)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Job{}, err
	}
	defer tx.Rollback()
	var current int
	var revision int64
	var targetType, scheduleKind, jobType string
	if err := tx.QueryRowContext(ctx, `SELECT current_version,revision,target_type,schedule_kind,job_type FROM jobs WHERE id=?`, jobID).Scan(&current, &revision, &targetType, &scheduleKind, &jobType); err != nil {
		return domain.Job{}, err
	}
	if revision != expectedRevision {
		return domain.Job{}, ErrConflict
	}
	if jobType == "health_check" && spec.Risk != "read" {
		return domain.Job{}, errors.New("health-check job versions must remain read-only")
	}
	if targetType == "group" && spec.Risk != "read" {
		return domain.Job{}, errors.New("group job versions must remain read-only")
	}
	if scheduleKind != "manual" && spec.Risk != "read" {
		var status, expires, storedDigest, serverScope string
		var maxRuns, usedRuns int
		if err := tx.QueryRowContext(ctx, `SELECT status,expires_at,max_runs,used_runs,payload_digest,server_scope FROM approval_requests WHERE id=?`, approvalID).Scan(&status, &expires, &maxRuns, &usedRuns, &storedDigest, &serverScope); err != nil {
			return domain.Job{}, errors.New("scheduled mutation requires a valid bounded approval")
		}
		var targetID int64
		if err := tx.QueryRowContext(ctx, `SELECT target_id FROM jobs WHERE id=?`, jobID).Scan(&targetID); err != nil {
			return domain.Job{}, err
		}
		if status != "approved" || storedDigest != approvalDigest || serverScope != strconv.FormatInt(targetID, 10) || !parseTime(expires).After(time.Now().UTC()) || maxRuns <= usedRuns {
			return domain.Job{}, errors.New("scheduled mutation requires a valid bounded approval")
		}
		controls.ApprovedUntil = parseTime(expires)
		controls.ApprovedMaxRuns = maxRuns - usedRuns
	}
	var targetCount int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM job_version_targets WHERE job_id=? AND job_version=?`, jobID, current).Scan(&targetCount); err != nil {
		return domain.Job{}, err
	}
	if targetCount < 1 || controls.CanaryCount > targetCount {
		return domain.Job{}, errors.New("invalid canary count for immutable target snapshot")
	}
	next := current + 1
	var approvedUntil any
	if !controls.ApprovedUntil.IsZero() {
		approvedUntil = formatTime(controls.ApprovedUntil)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO job_versions(job_id,version,executable,arguments_json,working_directory,timeout_seconds,max_retries,risk,target_cidrs,payload_digest,approval_id,created_at,approved_until,approval_digest,approved_max_runs,canary_count,batch_size,stop_on_failure) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, jobID, next, spec.Executable, string(arguments), spec.WorkingDirectory, spec.TimeoutSeconds, spec.MaxRetries, spec.Risk, spec.TargetCIDRs, hex.EncodeToString(digest[:]), nullableActorID(approvalID), formatTime(time.Now().UTC()), approvedUntil, approvalDigest, controls.ApprovedMaxRuns, controls.CanaryCount, controls.BatchSize, controls.StopOnFailure)
	if err != nil {
		return domain.Job{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO job_version_targets(job_id,job_version,server_id,ordinal,batch_number) SELECT job_id,?,server_id,ordinal,CASE WHEN ?>0 THEN CASE WHEN ordinal<? THEN 0 ELSE 1+(ordinal-?)/? END ELSE ordinal/? END FROM job_version_targets WHERE job_id=? AND job_version=?`, next, controls.CanaryCount, controls.CanaryCount, controls.CanaryCount, controls.BatchSize, controls.BatchSize, jobID, current); err != nil {
		return domain.Job{}, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE jobs SET current_version=?,updated_at=?,revision=revision+1 WHERE id=? AND revision=?`, next, formatTime(time.Now().UTC()), jobID, expectedRevision)
	if err != nil {
		return domain.Job{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return domain.Job{}, ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return domain.Job{}, err
	}
	return s.GetJob(ctx, jobID)
}

func (s *Store) ListJobRuns(ctx context.Context, jobID, after int64, limit int) ([]domain.JobRun, bool, error) {
	limit = boundedPageLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM job_runs WHERE (?=0 OR job_id=?) AND id>? ORDER BY id LIMIT ?`, jobID, jobID, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		ids = append(ids, id)
	}
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}
	items := make([]domain.JobRun, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetJobRun(ctx, id, false)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, rows.Err()
}
