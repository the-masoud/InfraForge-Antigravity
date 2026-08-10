package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func (s *Store) ListPolicies(ctx context.Context) ([]domain.Policy, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, effect, actor_scope, server_scope, operation,
			executable, argument_pattern, path_prefix, target_cidrs, risk,
			approval_required, enabled, priority, created_at, updated_at, revision
		FROM policies ORDER BY priority, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.Policy
	for rows.Next() {
		item, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) CreatePolicy(ctx context.Context, input domain.Policy) (domain.Policy, error) {
	if strings.TrimSpace(input.Name) == "" || strings.TrimSpace(input.Operation) == "" {
		return domain.Policy{}, errors.New("policy name and operation are required")
	}
	if input.Effect != "allow" && input.Effect != "deny" {
		return domain.Policy{}, errors.New("policy effect must be allow or deny")
	}
	if input.Risk == "" {
		input.Risk = "change"
	}
	if input.ActorScope == "" {
		input.ActorScope = "*"
	}
	if input.ServerScope == "" {
		input.ServerScope = "*"
	}
	if input.Priority == 0 {
		input.Priority = 100
	}
	input.Enabled = true
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO policies(
			name, description, effect, actor_scope, server_scope, operation, executable,
			argument_pattern, path_prefix, target_cidrs, risk, approval_required,
			enabled, priority, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		strings.TrimSpace(input.Name), strings.TrimSpace(input.Description), input.Effect,
		input.ActorScope, input.ServerScope, input.Operation, input.Executable,
		input.ArgumentPattern, input.PathPrefix, input.TargetCIDRs, input.Risk,
		input.ApprovalRequired, input.Enabled, input.Priority, now, now)
	if err != nil {
		return domain.Policy{}, err
	}
	id, _ := result.LastInsertId()
	return s.GetPolicy(ctx, id)
}

func (s *Store) GetPolicy(ctx context.Context, id int64) (domain.Policy, error) {
	item, err := scanPolicy(s.db.QueryRowContext(ctx, `
		SELECT id, name, description, effect, actor_scope, server_scope, operation,
			executable, argument_pattern, path_prefix, target_cidrs, risk,
			approval_required, enabled, priority, created_at, updated_at, revision
		FROM policies WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Policy{}, ErrNotFound
	}
	return item, err
}

func (s *Store) UpdatePolicy(ctx context.Context, id, revision int64, input domain.Policy) (domain.Policy, error) {
	if id < 1 || revision < 1 || strings.TrimSpace(input.Name) == "" || strings.TrimSpace(input.Operation) == "" {
		return domain.Policy{}, errors.New("policy ID, revision, name, and operation are required")
	}
	if input.Effect != "allow" && input.Effect != "deny" {
		return domain.Policy{}, errors.New("policy effect must be allow or deny")
	}
	if input.Priority == 0 {
		input.Priority = 100
	}
	result, err := s.db.ExecContext(ctx, `UPDATE policies SET name=?,description=?,effect=?,actor_scope=?,server_scope=?,operation=?,executable=?,argument_pattern=?,path_prefix=?,target_cidrs=?,risk=?,approval_required=?,enabled=?,priority=?,updated_at=?,revision=revision+1 WHERE id=? AND revision=?`, strings.TrimSpace(input.Name), strings.TrimSpace(input.Description), input.Effect, input.ActorScope, input.ServerScope, input.Operation, input.Executable, input.ArgumentPattern, input.PathPrefix, input.TargetCIDRs, input.Risk, input.ApprovalRequired, input.Enabled, input.Priority, formatTime(time.Now().UTC()), id, revision)
	if err != nil {
		return domain.Policy{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return domain.Policy{}, ErrConflict
	}
	return s.GetPolicy(ctx, id)
}
func (s *Store) DeletePolicy(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM policies WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

func scanPolicy(row scanner) (domain.Policy, error) {
	var item domain.Policy
	var created, updated string
	err := row.Scan(&item.ID, &item.Name, &item.Description, &item.Effect,
		&item.ActorScope, &item.ServerScope, &item.Operation, &item.Executable,
		&item.ArgumentPattern, &item.PathPrefix, &item.TargetCIDRs, &item.Risk,
		&item.ApprovalRequired, &item.Enabled, &item.Priority, &created, &updated, &item.Revision)
	if err != nil {
		return domain.Policy{}, err
	}
	item.CreatedAt, item.UpdatedAt = parseTime(created), parseTime(updated)
	return item, nil
}

func (s *Store) CreateApproval(
	ctx context.Context,
	actor domain.Actor,
	operation, serverScope, digest string,
	payload []byte,
	risk, reason string,
	maxRuns int,
	expiresAt time.Time,
) (domain.Approval, error) {
	if maxRuns < 1 {
		maxRuns = 1
	}
	if expiresAt.IsZero() || expiresAt.After(time.Now().UTC().Add(30*24*time.Hour)) {
		expiresAt = time.Now().UTC().Add(24 * time.Hour)
	}
	ciphertext, err := s.vault.Encrypt(string(payload))
	if err != nil {
		return domain.Approval{}, err
	}
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO approval_requests(
			requester_type, requester_id, operation, server_scope, payload_digest,
			payload_ciphertext, risk, status, reason, max_runs, expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)`,
		actor.Type, nullableActorID(actor.ID), operation, serverScope, digest, ciphertext,
		risk, truncate(reason, 500), maxRuns, formatTime(expiresAt), now, now)
	if err != nil {
		return domain.Approval{}, err
	}
	id, _ := result.LastInsertId()
	return s.GetApproval(ctx, id)
}

func (s *Store) GetApproval(ctx context.Context, id int64) (domain.Approval, error) {
	return scanApproval(s.db.QueryRowContext(ctx, `
		SELECT id, requester_type, requester_id, operation, server_scope, payload_digest,
			risk, status, reason, max_runs, used_runs, expires_at, created_at, updated_at
		FROM approval_requests WHERE id=?`, id))
}

func (s *Store) ListApprovals(ctx context.Context, status string, limit int) ([]domain.Approval, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	query := `
		SELECT id, requester_type, requester_id, operation, server_scope, payload_digest,
			risk, status, reason, max_runs, used_runs, expires_at, created_at, updated_at
		FROM approval_requests`
	var args []any
	if status != "" {
		query += ` WHERE status=?`
		args = append(args, status)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.Approval
	for rows.Next() {
		item, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func scanApproval(row scanner) (domain.Approval, error) {
	var item domain.Approval
	var requesterID sql.NullInt64
	var expires, created, updated string
	err := row.Scan(&item.ID, &item.RequesterType, &requesterID, &item.Operation,
		&item.ServerScope, &item.PayloadDigest, &item.Risk, &item.Status, &item.Reason,
		&item.MaxRuns, &item.UsedRuns, &expires, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Approval{}, ErrNotFound
	}
	if err != nil {
		return domain.Approval{}, err
	}
	if requesterID.Valid {
		item.RequesterID = requesterID.Int64
	}
	item.ExpiresAt, item.CreatedAt, item.UpdatedAt =
		parseTime(expires), parseTime(created), parseTime(updated)
	return item, nil
}

func (s *Store) DecideApproval(
	ctx context.Context,
	id int64,
	approver domain.Actor,
	decision, comment string,
) (domain.Approval, error) {
	if approver.Type != "user" || !approver.MFAVerified {
		return domain.Approval{}, errors.New("an MFA-verified human approver is required")
	}
	if decision != "approve" && decision != "deny" {
		return domain.Approval{}, errors.New("decision must be approve or deny")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Approval{}, err
	}
	defer tx.Rollback()
	var requesterID sql.NullInt64
	var status, expires string
	if err := tx.QueryRowContext(ctx, `
		SELECT requester_id, status, expires_at FROM approval_requests WHERE id=?`, id).
		Scan(&requesterID, &status, &expires); err != nil {
		return domain.Approval{}, err
	}
	if requesterID.Valid && requesterID.Int64 == approver.ID {
		return domain.Approval{}, errors.New("requesters cannot approve their own operation")
	}
	if status != "pending" || !parseTime(expires).After(time.Now().UTC()) {
		return domain.Approval{}, errors.New("approval is not pending")
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO approval_decisions(approval_id, approver_user_id, decision, comment, created_at)
		VALUES (?, ?, ?, ?, ?)`, id, approver.ID, decision, truncate(comment, 500),
		formatTime(time.Now().UTC())); err != nil {
		return domain.Approval{}, err
	}
	newStatus := "approved"
	if decision == "deny" {
		newStatus = "denied"
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approval_requests SET status=?, updated_at=? WHERE id=?`,
		newStatus, formatTime(time.Now().UTC()), id); err != nil {
		return domain.Approval{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.Approval{}, err
	}
	return s.GetApproval(ctx, id)
}

func (s *Store) ConsumeApproval(ctx context.Context, id int64, digest string) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE approval_requests
		SET used_runs=used_runs+1,
			status=CASE WHEN used_runs+1>=max_runs THEN 'consumed' ELSE status END,
			updated_at=?
		WHERE id=? AND payload_digest=? AND status='approved' AND expires_at>? AND used_runs<max_runs`,
		formatTime(time.Now().UTC()), id, digest, formatTime(time.Now().UTC()))
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return fmt.Errorf("approval is invalid, expired, consumed, or bound to a different payload")
	}
	return nil
}

func nullableActorID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}
