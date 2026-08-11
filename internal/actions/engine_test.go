package actions

import (
	"context"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/sshx"
)

type mockEngineStore struct {
	mockStoreAuditRecorder
	policy   domain.ActionPolicy
	optIn    bool
	crashed  []string
	requests map[string]domain.ActionRequest
}

func newMockEngineStore() *mockEngineStore {
	return &mockEngineStore{
		requests: make(map[string]domain.ActionRequest),
	}
}

func (m *mockEngineStore) SaveActionPolicy(ctx context.Context, policy domain.ActionPolicy) error {
	m.policy = policy
	return nil
}

func (m *mockEngineStore) GetActionPolicy(ctx context.Context, policyID string) (domain.ActionPolicy, error) {
	if m.policy.PolicyID != "" {
		return m.policy, nil
	}
	return domain.ActionPolicy{}, ErrPolicyDenied
}

func (m *mockEngineStore) CreateActionRequest(ctx context.Context, req domain.ActionRequest, requesterID, status string) error {
	m.requests[req.RequestID] = req
	return nil
}

func (m *mockEngineStore) GetActionRequest(ctx context.Context, requestID string) (domain.ActionRequest, string, string, error) {
	req, ok := m.requests[requestID]
	if !ok {
		return domain.ActionRequest{}, "", "", ErrPolicyDenied
	}
	return req, "user-op", "submitted", nil
}

func (m *mockEngineStore) UpdateActionRequestStatus(ctx context.Context, requestID, status string) error {
	return nil
}

func (m *mockEngineStore) SaveActionApproval(ctx context.Context, decision domain.AuthorizationDecision, requestID, policyID string) error {
	return nil
}

func (m *mockEngineStore) IsServerAutonomousRemediationEnabled(ctx context.Context, serverID int64) (bool, error) {
	return m.optIn, nil
}

func (m *mockEngineStore) RecoverPendingExecutions(ctx context.Context) ([]string, error) {
	return m.crashed, nil
}

func TestVerifierAndRollbackPipeline(t *testing.T) {
	ctx := context.Background()
	loader := &mockSecretLoader{server: domain.ServerSecret{Server: domain.Server{ID: 1, Enabled: true}}}
	runner := &mockSSHRunner{result: sshx.CommandResult{ExitCode: 0, Stdout: "active"}}

	verifier := NewVerifier(runner, loader)
	action := testAuthorizedAction(t, 1, "nginx")

	result := domain.ActionResult{
		ActionID: action.ActionID(),
		Outcome:  domain.ActionExecutionSucceeded,
	}

	// 1. Verify success returns VerificationResolved
	verif, err := verifier.Verify(ctx, action, result)
	if err != nil || verif.Outcome != domain.VerificationResolved {
		t.Fatalf("expected VerificationResolved, got %+v err=%v", verif, err)
	}

	// 2. Static Rollback testing
	rollbackExec := NewRollbackExecutor(runner, loader)
	rbStatus, rbMsg, err := rollbackExec.ExecuteRollback(ctx, action, verif)
	if err != nil || rbStatus != domain.RollbackUnavailable {
		t.Fatalf("expected RollbackUnavailable when no static command declared, got status=%s msg=%s err=%v", rbStatus, rbMsg, err)
	}
}

func TestActionEngineEndToEndAndCrashRecovery(t *testing.T) {
	ctx := context.Background()
	loader := &mockSecretLoader{server: domain.ServerSecret{Server: domain.Server{ID: 1, Enabled: true}}}
	runner := &mockSSHRunner{result: sshx.CommandResult{ExitCode: 0, Stdout: "active"}}
	store := newMockEngineStore()

	validator := NewPolicyValidator(store)
	authorizer := NewAuthorizer()
	checker := NewPreconditionChecker(loader)
	executor := NewExecutor(checker, runner, loader, store, &DummyEncryptor{})
	verifier := NewVerifier(runner, loader)
	rollback := NewRollbackExecutor(runner, loader)

	engine := NewActionEngine(validator, authorizer, executor, verifier, rollback, store, 2)

	// 1. Crash recovery test
	store.crashed = []string{"crashed-act-100", "crashed-act-101"}
	recovered, err := engine.RecoverCrashedExecutions(ctx)
	if err != nil || recovered != 2 {
		t.Fatalf("expected 2 recovered crashed executions, got %d err=%v", recovered, err)
	}

	// 2. End-to-end SubmitAndExecute test
	req := testAuthorizedAction(t, 1, "nginx").Request()
	execRes, verifRes, err := engine.SubmitAndExecute(ctx, req, "user-op", "user-lead", "memory leak remediation")
	if err != nil {
		t.Fatalf("expected SubmitAndExecute to succeed, got %v", err)
	}
	if execRes.Outcome != domain.ActionExecutionSucceeded || verifRes.Outcome != domain.VerificationResolved {
		t.Fatalf("expected succeeded & resolved, got exec=%+v verif=%+v", execRes, verifRes)
	}
}
