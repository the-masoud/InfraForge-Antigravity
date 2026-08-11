package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

var (
	ErrActionNotFound       = errors.New("action not found")
	ErrActionPolicyNotFound = errors.New("action policy not found")
	ErrActionConflict       = errors.New("action operation conflict or duplicate nonce")
)

// SetServerAutonomousRemediation enables or disables autonomous remediation for a server.
func (s *Store) SetServerAutonomousRemediation(ctx context.Context, serverID int64, enabled bool) error {
	now := formatTime(time.Now().UTC())
	enabledVal := 0
	if enabled {
		enabledVal = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE servers SET autonomous_remediation_enabled=?, updated_at=? WHERE id=?`, enabledVal, now, serverID)
	if err != nil {
		return fmt.Errorf("update autonomous remediation: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// IsServerAutonomousRemediationEnabled checks if autonomous remediation is enabled for a server.
func (s *Store) IsServerAutonomousRemediationEnabled(ctx context.Context, serverID int64) (bool, error) {
	var enabled int
	err := s.db.QueryRowContext(ctx, `SELECT autonomous_remediation_enabled FROM servers WHERE id=?`, serverID).Scan(&enabled)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, err
	}
	return enabled == 1, nil
}

// SaveActionPolicy creates or updates an ActionPolicy in SQLite.
func (s *Store) SaveActionPolicy(ctx context.Context, policy domain.ActionPolicy) error {
	now := formatTime(time.Now().UTC())
	if policy.MaxTargets <= 0 {
		policy.MaxTargets = 1
	}
	if policy.MaxConcurrency <= 0 {
		policy.MaxConcurrency = 1
	}
	if policy.MaxExecutionsPerWindow <= 0 {
		policy.MaxExecutionsPerWindow = 5
	}
	if policy.ExecutionWindow <= 0 {
		policy.ExecutionWindow = time.Hour
	}
	if policy.MaxTimeout <= 0 {
		policy.MaxTimeout = 2 * time.Minute
	}
	allowedActions, _ := json.Marshal(policy.AllowedActions)
	forbiddenActions, _ := json.Marshal(policy.ForbiddenActions)
	allowedServers, _ := json.Marshal(policy.AllowedServerIDs)
	allowedEnvs, _ := json.Marshal(policy.AllowedEnvironments)
	allowedRes, _ := json.Marshal(policy.AllowedResourceTypes)
	paramConstraints, _ := json.Marshal(policy.ParameterConstraints)
	safetyRules, _ := json.Marshal(policy.SafetyRules)
	autonomousConds, _ := json.Marshal(policy.AutonomousConditions)
	verificationPolicy, _ := json.Marshal(policy.Verification)

	var validFromStr, validUntilStr *string
	if policy.ValidFrom != nil {
		v := formatTime(policy.ValidFrom.UTC())
		validFromStr = &v
	}
	if policy.ValidUntil != nil {
		v := formatTime(policy.ValidUntil.UTC())
		validUntilStr = &v
	}

	query := `INSERT INTO action_policies (
		policy_id, mode, allowed_actions_json, forbidden_actions_json, allowed_server_ids_json,
		allowed_environments_json, allowed_resource_types_json, parameter_constraints_json,
		required_permission, maximum_risk, max_targets, max_concurrency, max_executions_per_window,
		execution_window_seconds, valid_from, valid_until, max_timeout_seconds, rollback_policy,
		static_rollback_command, verification_policy_json, safety_rules_json, autonomous_conditions_json,
		created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(policy_id) DO UPDATE SET
		mode=excluded.mode,
		allowed_actions_json=excluded.allowed_actions_json,
		forbidden_actions_json=excluded.forbidden_actions_json,
		allowed_server_ids_json=excluded.allowed_server_ids_json,
		allowed_environments_json=excluded.allowed_environments_json,
		allowed_resource_types_json=excluded.allowed_resource_types_json,
		parameter_constraints_json=excluded.parameter_constraints_json,
		required_permission=excluded.required_permission,
		maximum_risk=excluded.maximum_risk,
		max_targets=excluded.max_targets,
		max_concurrency=excluded.max_concurrency,
		max_executions_per_window=excluded.max_executions_per_window,
		execution_window_seconds=excluded.execution_window_seconds,
		valid_from=excluded.valid_from,
		valid_until=excluded.valid_until,
		max_timeout_seconds=excluded.max_timeout_seconds,
		rollback_policy=excluded.rollback_policy,
		static_rollback_command=excluded.static_rollback_command,
		verification_policy_json=excluded.verification_policy_json,
		safety_rules_json=excluded.safety_rules_json,
		autonomous_conditions_json=excluded.autonomous_conditions_json,
		updated_at=excluded.updated_at`

	_, err := s.db.ExecContext(ctx, query,
		policy.PolicyID, string(policy.Mode), string(allowedActions), string(forbiddenActions), string(allowedServers),
		string(allowedEnvs), string(allowedRes), string(paramConstraints), policy.RequiredPermission, string(policy.MaximumRisk),
		policy.MaxTargets, policy.MaxConcurrency, policy.MaxExecutionsPerWindow, int64(policy.ExecutionWindow.Seconds()),
		validFromStr, validUntilStr, int64(policy.MaxTimeout.Seconds()), string(policy.Rollback),
		"", string(verificationPolicy), string(safetyRules), string(autonomousConds), now, now,
	)
	if err != nil {
		return fmt.Errorf("save action policy: %w", err)
	}
	return nil
}

// GetActionPolicy retrieves an ActionPolicy by policyID.
func (s *Store) GetActionPolicy(ctx context.Context, policyID string) (domain.ActionPolicy, error) {
	row := s.db.QueryRowContext(ctx, `SELECT policy_id, mode, allowed_actions_json, forbidden_actions_json, allowed_server_ids_json,
		allowed_environments_json, allowed_resource_types_json, parameter_constraints_json, required_permission, maximum_risk,
		max_targets, max_concurrency, max_executions_per_window, execution_window_seconds, valid_from, valid_until,
		max_timeout_seconds, rollback_policy, verification_policy_json, safety_rules_json, autonomous_conditions_json
		FROM action_policies WHERE policy_id=?`, policyID)

	var p domain.ActionPolicy
	var mode, allowedActions, forbiddenActions, allowedServers, allowedEnvs, allowedRes, paramConstraints string
	var reqPerm, maxRisk, rollback, verifPolicy, safetyRules, autoConds string
	var maxTargets, maxConcurrency, maxExecsWindow int
	var windowSecs, timeoutSecs int64
	var validFromStr, validUntilStr sql.NullString

	err := row.Scan(&p.PolicyID, &mode, &allowedActions, &forbiddenActions, &allowedServers, &allowedEnvs, &allowedRes,
		&paramConstraints, &reqPerm, &maxRisk, &maxTargets, &maxConcurrency, &maxExecsWindow, &windowSecs, &validFromStr,
		&validUntilStr, &timeoutSecs, &rollback, &verifPolicy, &safetyRules, &autoConds)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ActionPolicy{}, ErrActionPolicyNotFound
		}
		return domain.ActionPolicy{}, err
	}

	p.Mode = domain.ActionPolicyMode(mode)
	p.RequiredPermission = reqPerm
	p.MaximumRisk = domain.ActionRisk(maxRisk)
	p.MaxTargets = maxTargets
	p.MaxConcurrency = maxConcurrency
	p.MaxExecutionsPerWindow = maxExecsWindow
	p.ExecutionWindow = time.Duration(windowSecs) * time.Second
	p.MaxTimeout = time.Duration(timeoutSecs) * time.Second
	p.Rollback = domain.RollbackPolicy(rollback)

	_ = json.Unmarshal([]byte(allowedActions), &p.AllowedActions)
	_ = json.Unmarshal([]byte(forbiddenActions), &p.ForbiddenActions)
	_ = json.Unmarshal([]byte(allowedServers), &p.AllowedServerIDs)
	_ = json.Unmarshal([]byte(allowedEnvs), &p.AllowedEnvironments)
	_ = json.Unmarshal([]byte(allowedRes), &p.AllowedResourceTypes)
	_ = json.Unmarshal([]byte(paramConstraints), &p.ParameterConstraints)
	_ = json.Unmarshal([]byte(verifPolicy), &p.Verification)
	_ = json.Unmarshal([]byte(safetyRules), &p.SafetyRules)
	_ = json.Unmarshal([]byte(autoConds), &p.AutonomousConditions)

	if validFromStr.Valid && validFromStr.String != "" {
		t := parseTime(validFromStr.String)
		p.ValidFrom = &t
	}
	if validUntilStr.Valid && validUntilStr.String != "" {
		t := parseTime(validUntilStr.String)
		p.ValidUntil = &t
	}
	return p, nil
}

// CreateActionRequest persists a new ActionRequest.
func (s *Store) CreateActionRequest(ctx context.Context, req domain.ActionRequest, requesterID, status string) error {
	now := formatTime(time.Now().UTC())
	paramsJSON, _ := json.Marshal(req.Parameters)
	evidenceJSON, _ := json.Marshal(req.Evidence)
	scopeJSON, _ := json.Marshal(req.Scope)
	precondsJSON, _ := json.Marshal(req.Preconditions)

	reqAt := formatTime(req.RequestedAt.UTC())
	query := `INSERT INTO action_requests (
		request_id, server_id, action_type, target_resource, parameters_json, reason, evidence_json,
		confidence, risk, scope_json, preconditions_json, expected_result, requester_principal_id, status,
		requested_at, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := s.db.ExecContext(ctx, query,
		req.RequestID, req.Target.ServerID, string(req.Type), req.Target.Resource, string(paramsJSON),
		req.Reason, string(evidenceJSON), req.Confidence, string(req.Risk), string(scopeJSON),
		string(precondsJSON), req.ExpectedResult, requesterID, status, reqAt, now, now,
	)
	if err != nil {
		return fmt.Errorf("create action request: %w", err)
	}
	return nil
}

// GetActionRequest retrieves an ActionRequest by requestID.
func (s *Store) GetActionRequest(ctx context.Context, requestID string) (domain.ActionRequest, string, string, error) {
	row := s.db.QueryRowContext(ctx, `SELECT request_id, server_id, action_type, target_resource, parameters_json,
		reason, evidence_json, confidence, risk, scope_json, preconditions_json, expected_result, requester_principal_id,
		status, requested_at FROM action_requests WHERE request_id=?`, requestID)

	var req domain.ActionRequest
	var actionType, paramsJSON, evidenceJSON, risk, scopeJSON, precondsJSON, requesterID, status, reqAtStr string
	err := row.Scan(&req.RequestID, &req.Target.ServerID, &actionType, &req.Target.Resource, &paramsJSON,
		&req.Reason, &evidenceJSON, &req.Confidence, &risk, &scopeJSON, &precondsJSON, &req.ExpectedResult,
		&requesterID, &status, &reqAtStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ActionRequest{}, "", "", ErrActionNotFound
		}
		return domain.ActionRequest{}, "", "", err
	}

	req.Type = domain.ActionType(actionType)
	req.Risk = domain.ActionRisk(risk)
	req.RequestedAt = parseTime(reqAtStr)
	_ = json.Unmarshal([]byte(paramsJSON), &req.Parameters)
	_ = json.Unmarshal([]byte(evidenceJSON), &req.Evidence)
	_ = json.Unmarshal([]byte(scopeJSON), &req.Scope)
	_ = json.Unmarshal([]byte(precondsJSON), &req.Preconditions)

	return req, requesterID, status, nil
}

// UpdateActionRequestStatus updates request status.
func (s *Store) UpdateActionRequestStatus(ctx context.Context, requestID, status string) error {
	now := formatTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `UPDATE action_requests SET status=?, updated_at=? WHERE request_id=?`, status, now, requestID)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrActionNotFound
	}
	return nil
}

// SaveActionApproval records an authorization decision for an ActionRequest.
func (s *Store) SaveActionApproval(ctx context.Context, decision domain.AuthorizationDecision, requestID, policyID string) error {
	now := formatTime(time.Now().UTC())
	approvedVal := 0
	if decision.Approved {
		approvedVal = 1
	}
	decidedAtStr := formatTime(decision.DecidedAt.UTC())
	expiresAtStr := formatTime(decision.ExpiresAt.UTC())

	query := `INSERT INTO action_approvals (
		decision_id, request_id, policy_id, approved, reason, authority_principal_id, mode,
		intent_digest, policy_digest, replay_policy, decided_at, expires_at, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := s.db.ExecContext(ctx, query,
		decision.DecisionID, requestID, policyID, approvedVal, decision.Reason, decision.Authority,
		string(decision.Mode), decision.IntentDigest, decision.PolicyDigest, string(decision.Replay),
		decidedAtStr, expiresAtStr, now,
	)
	if err != nil {
		return fmt.Errorf("save action approval: %w", err)
	}
	return nil
}

// RecordActionExecution creates an execution record with unique nonce tracking.
func (s *Store) RecordActionExecution(ctx context.Context, actionID, requestID string, serverID int64, decisionID, intentDigest, nonce, status string) error {
	now := formatTime(time.Now().UTC())
	query := `INSERT INTO action_executions (
		action_id, request_id, server_id, decision_id, intent_digest, execution_nonce, status,
		created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := s.db.ExecContext(ctx, query, actionID, requestID, serverID, decisionID, intentDigest, nonce, status, now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrActionConflict
		}
		return fmt.Errorf("record action execution: %w", err)
	}
	return nil
}

// UpdateActionExecutionState updates execution status, timestamps, outcome, and verification results.
func (s *Store) UpdateActionExecutionState(ctx context.Context, actionID, status string, outcome *domain.ActionExecutionOutcome, verification *domain.VerificationOutcome, rollback *domain.RollbackStatus, stdoutCipher, stderrCipher string, exitCode int, failureReason string, auditLogID *int64) error {
	now := formatTime(time.Now().UTC())
	var outcomeStr, verifStr, rollbackStr *string
	if outcome != nil {
		v := string(*outcome)
		outcomeStr = &v
	}
	if verification != nil {
		v := string(*verification)
		verifStr = &v
	}
	if rollback != nil {
		v := string(*rollback)
		rollbackStr = &v
	}

	var startedAt, completedAt *string
	if status == "executing" {
		startedAt = &now
	}
	if status == "succeeded" || status == "failed" || status == "timed_out" || status == "cancelled" || status == "outcome_unknown" {
		completedAt = &now
	}

	query := `UPDATE action_executions SET
		status = ?,
		execution_outcome = COALESCE(?, execution_outcome),
		verification_assessment = COALESCE(?, verification_assessment),
		rollback_status = COALESCE(?, rollback_status),
		stdout_ciphertext = CASE WHEN ? != '' THEN ? ELSE stdout_ciphertext END,
		stderr_ciphertext = CASE WHEN ? != '' THEN ? ELSE stderr_ciphertext END,
		exit_code = CASE WHEN ? >= 0 THEN ? ELSE exit_code END,
		failure_reason = CASE WHEN ? != '' THEN ? ELSE failure_reason END,
		audit_log_id = COALESCE(?, audit_log_id),
		started_at = COALESCE(?, started_at),
		completed_at = COALESCE(?, completed_at),
		updated_at = ?
		WHERE action_id = ?`

	res, err := s.db.ExecContext(ctx, query,
		status, outcomeStr, verifStr, rollbackStr, stdoutCipher, stdoutCipher, stderrCipher, stderrCipher,
		exitCode, exitCode, failureReason, failureReason, auditLogID, startedAt, completedAt, now, actionID,
	)
	if err != nil {
		return fmt.Errorf("update action execution state: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrActionNotFound
	}
	return nil
}

// ListActionRequests lists action requests for a server.
func (s *Store) ListActionRequests(ctx context.Context, serverID int64, limit int) ([]domain.ActionRequest, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT request_id, server_id, action_type, target_resource, parameters_json,
		reason, evidence_json, confidence, risk, scope_json, preconditions_json, expected_result, requested_at
		FROM action_requests WHERE server_id=? ORDER BY id DESC LIMIT ?`, serverID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []domain.ActionRequest
	for rows.Next() {
		var req domain.ActionRequest
		var actionType, paramsJSON, evidenceJSON, risk, scopeJSON, precondsJSON, reqAtStr string
		if err := rows.Scan(&req.RequestID, &req.Target.ServerID, &actionType, &req.Target.Resource, &paramsJSON,
			&req.Reason, &evidenceJSON, &req.Confidence, &risk, &scopeJSON, &precondsJSON, &req.ExpectedResult, &reqAtStr); err != nil {
			return nil, err
		}
		req.Type = domain.ActionType(actionType)
		req.Risk = domain.ActionRisk(risk)
		req.RequestedAt = parseTime(reqAtStr)
		_ = json.Unmarshal([]byte(paramsJSON), &req.Parameters)
		_ = json.Unmarshal([]byte(evidenceJSON), &req.Evidence)
		_ = json.Unmarshal([]byte(scopeJSON), &req.Scope)
		_ = json.Unmarshal([]byte(precondsJSON), &req.Preconditions)
		items = append(items, req)
	}
	return items, rows.Err()
}

// RecoverPendingExecutions returns actions that were in-flight when app crashed.
func (s *Store) RecoverPendingExecutions(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT action_id FROM action_executions WHERE status IN ('executing','checking_preconditions','audit_persisting','verifying','rollback_executing')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
