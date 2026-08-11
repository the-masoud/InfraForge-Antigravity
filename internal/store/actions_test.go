package store

import (
	"context"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestPhase7StorePersistenceAndAutonomy(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	options := DefaultOpenOptions()
	options.DisableBackup = true
	repo, err := OpenWithOptions(ctx, dir, testVault(t, dir), options)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer repo.Close()

	// Verify Schema 13
	var version int
	if err := repo.db.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&version); err != nil || version != 13 {
		t.Fatalf("expected schema version 13, got %d (err: %v)", version, err)
	}

	// Create test server
	enabled := true
	server, err := repo.CreateServer(ctx, domain.ServerInput{
		Name:     "phase7-test-server",
		Host:     "192.0.2.50",
		Port:     22,
		Username: "infra",
		AuthType: domain.AuthPassword,
		Password: "test-password",
		Enabled:  &enabled,
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}

	// 1. Verify autonomous remediation default is OFF
	autoEnabled, err := repo.IsServerAutonomousRemediationEnabled(ctx, server.ID)
	if err != nil || autoEnabled {
		t.Fatalf("expected autonomous remediation OFF by default, got enabled=%v err=%v", autoEnabled, err)
	}

	// Opt-in to autonomous remediation
	if err := repo.SetServerAutonomousRemediation(ctx, server.ID, true); err != nil {
		t.Fatalf("set autonomous remediation true: %v", err)
	}
	autoEnabled, err = repo.IsServerAutonomousRemediationEnabled(ctx, server.ID)
	if err != nil || !autoEnabled {
		t.Fatalf("expected autonomous remediation ON after opt-in, got %v", autoEnabled)
	}

	// 2. Action Policy CRUD
	policy := domain.ActionPolicy{
		PolicyID:             "policy-restart-nginx",
		Mode:                 domain.ActionPolicyHumanApproval,
		AllowedActions:       []domain.ActionType{domain.ActionRestartService},
		AllowedServerIDs:     []int64{server.ID},
		RequiredPermission:   "actions.execute",
		MaximumRisk:          domain.ActionRiskModerate,
		MaxTargets:           1,
		MaxConcurrency:       1,
		ExecutionWindow:      time.Hour,
		MaxTimeout:           2 * time.Minute,
		Rollback:             domain.RollbackOptional,
		Verification:         domain.ActionVerificationPolicy{Required: true, MaxWait: 30 * time.Second},
		SafetyRules:          []string{"rule-1"},
		AutonomousConditions: []string{"cond-1"},
	}
	if err := repo.SaveActionPolicy(ctx, policy); err != nil {
		t.Fatalf("save policy: %v", err)
	}
	loadedPolicy, err := repo.GetActionPolicy(ctx, policy.PolicyID)
	if err != nil || loadedPolicy.PolicyID != policy.PolicyID || loadedPolicy.Mode != policy.Mode {
		t.Fatalf("get policy mismatch: %+v err=%v", loadedPolicy, err)
	}

	// 3. Action Request CRUD
	now := time.Now().UTC().Truncate(time.Second)
	req := domain.ActionRequest{
		RequestID:      "req-1001",
		Target:         domain.ActionTarget{ServerID: server.ID, Resource: "nginx.service"},
		Type:           domain.ActionRestartService,
		Parameters:     []domain.ActionParameter{{Name: "service_name", Type: domain.ActionParameterString, Value: "nginx"}},
		Reason:         "high_memory",
		Confidence:     0.95,
		Risk:           domain.ActionRiskModerate,
		ExpectedResult: "nginx active",
		RequestedAt:    now,
	}
	if err := repo.CreateActionRequest(ctx, req, "user-admin", "submitted"); err != nil {
		t.Fatalf("create request: %v", err)
	}
	loadedReq, reqUser, status, err := repo.GetActionRequest(ctx, req.RequestID)
	if err != nil || loadedReq.RequestID != req.RequestID || reqUser != "user-admin" || status != "submitted" {
		t.Fatalf("get request mismatch: req=%+v user=%s status=%s err=%v", loadedReq, reqUser, status, err)
	}

	if err := repo.UpdateActionRequestStatus(ctx, req.RequestID, "authorized"); err != nil {
		t.Fatalf("update request status: %v", err)
	}

	// 4. Action Approval CRUD
	decision := domain.AuthorizationDecision{
		DecisionID:   "dec-2001",
		Approved:     true,
		Reason:       "approved by lead",
		Authority:    "user-lead",
		Mode:         domain.ActionPolicyHumanApproval,
		IntentDigest: "digest-abc-123",
		PolicyDigest: "policy-digest-456",
		Replay:       domain.AuthorizationOneTime,
		DecidedAt:    now,
		ExpiresAt:    now.Add(time.Hour),
	}
	if err := repo.SaveActionApproval(ctx, decision, req.RequestID, policy.PolicyID); err != nil {
		t.Fatalf("save approval: %v", err)
	}

	// 5. Action Execution & Nonce Constraint Test
	actionID := "act-3001"
	nonce := "nonce-xyz-789"
	if err := repo.RecordActionExecution(ctx, actionID, req.RequestID, server.ID, decision.DecisionID, decision.IntentDigest, nonce, "executing"); err != nil {
		t.Fatalf("record execution: %v", err)
	}

	// Attempt duplicate nonce insertion (must fail with ErrActionConflict)
	err = repo.RecordActionExecution(ctx, "act-duplicate", req.RequestID, server.ID, decision.DecisionID, decision.IntentDigest, nonce, "executing")
	if err == nil || err != ErrActionConflict {
		t.Fatalf("expected ErrActionConflict on duplicate nonce, got %v", err)
	}

	// Update execution state to succeeded
	outcome := domain.ActionExecutionSucceeded
	verif := domain.VerificationResolved
	rollback := domain.RollbackUnavailable
	if err := repo.UpdateActionExecutionState(ctx, actionID, "succeeded", &outcome, &verif, &rollback, "cipher-out", "cipher-err", 0, "", nil); err != nil {
		t.Fatalf("update execution state: %v", err)
	}

	// 6. Action Listing & Crash Recovery Check
	requests, err := repo.ListActionRequests(ctx, server.ID, 10)
	if err != nil || len(requests) != 1 || requests[0].RequestID != req.RequestID {
		t.Fatalf("list action requests mismatch: %+v err=%v", requests, err)
	}

	pending, err := repo.RecoverPendingExecutions(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatalf("expected 0 pending crashed executions, got %v err=%v", pending, err)
	}
}
