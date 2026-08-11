package actions

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/sshx"
)

type mockSecretLoader struct {
	server domain.ServerSecret
	err    error
}

func (m *mockSecretLoader) GetServerSecret(ctx context.Context, serverID int64) (domain.ServerSecret, error) {
	if m.err != nil {
		return domain.ServerSecret{}, m.err
	}
	return m.server, nil
}

type mockSSHRunner struct {
	result   sshx.CommandResult
	err      error
	executed bool
	lastCmd  string
}

func (m *mockSSHRunner) RunCommand(ctx context.Context, server domain.ServerSecret, command string) (sshx.CommandResult, error) {
	m.executed = true
	m.lastCmd = command
	if m.err != nil {
		return sshx.CommandResult{}, m.err
	}
	return m.result, nil
}

type mockStoreAuditRecorder struct {
	recordErr error
	updateErr error
	recorded  bool
	updated   bool
}

func (m *mockStoreAuditRecorder) RecordActionExecution(ctx context.Context, actionID, requestID string, serverID int64, decisionID, intentDigest, nonce, status string) error {
	if m.recordErr != nil {
		return m.recordErr
	}
	m.recorded = true
	return nil
}

func (m *mockStoreAuditRecorder) UpdateActionExecutionState(ctx context.Context, actionID, status string, outcome *domain.ActionExecutionOutcome, verification *domain.VerificationOutcome, rollback *domain.RollbackStatus, stdoutCipher, stderrCipher string, exitCode int, failureReason string, auditLogID *int64) error {
	if m.updateErr != nil {
		return m.updateErr
	}
	m.updated = true
	return nil
}

func testAuthorizedAction(t *testing.T, serverID int64, serviceName string) domain.AuthorizedAction {
	req := domain.ActionRequest{
		RequestID: "req-test-1",
		Target:    domain.ActionTarget{ServerID: serverID, ResourceType: "service", Resource: serviceName + ".service"},
		Type:      domain.ActionRestartService,
		Parameters: []domain.ActionParameter{
			{Name: "service_name", Type: domain.ActionParameterString, Value: serviceName},
		},
		Reason:         "test restart service",
		Evidence:       []domain.EvidenceReference{{Kind: "alert", Reference: "alert-101"}},
		Confidence:     1.0,
		Risk:           domain.ActionRiskModerate,
		Scope:          domain.ActionScope{ServerIDs: []int64{serverID}, Resources: []string{serviceName + ".service"}},
		ExpectedResult: "active",
		RequestedAt:    time.Now().UTC(),
	}
	policy := domain.ActionPolicy{
		PolicyID:               "pol-1",
		Mode:                   domain.ActionPolicyHumanApproval,
		AllowedActions:         []domain.ActionType{domain.ActionRestartService},
		AllowedServerIDs:       []int64{serverID},
		AllowedResourceTypes:   []string{"service"},
		ParameterConstraints:   []domain.ActionParameterConstraint{{Name: "service_name", AllowedTypes: []domain.ActionParameterType{domain.ActionParameterString}}},
		RequiredPermission:     "actions.execute",
		MaximumRisk:            domain.ActionRiskModerate,
		MaxTargets:             1,
		MaxConcurrency:         1,
		MaxExecutionsPerWindow: 5,
		ExecutionWindow:        time.Hour,
		MaxTimeout:             2 * time.Second,
		Rollback:               domain.RollbackOptional,
		SafetyRules:            []string{"rule-1"},
	}
	intentDigest, err := domain.ActionRequestDigest(req)
	if err != nil {
		t.Fatalf("request digest: %v", err)
	}
	policyDigest, err := domain.ActionPolicyDigest(policy)
	if err != nil {
		t.Fatalf("policy digest: %v", err)
	}
	now := time.Now().UTC()
	decision := domain.AuthorizationDecision{
		DecisionID:   "dec-1",
		Approved:     true,
		Reason:       "test authorization approved",
		Authority:    "lead-operator",
		Mode:         domain.ActionPolicyHumanApproval,
		IntentDigest: intentDigest,
		PolicyDigest: policyDigest,
		Replay:       domain.AuthorizationOneTime,
		DecidedAt:    now,
		ExpiresAt:    now.Add(time.Hour),
	}
	action, err := domain.NewAuthorizedAction("act-test-1", req, policy, decision, now)
	if err != nil {
		t.Fatalf("new authorized action: %v", err)
	}
	return action
}

func TestExecutorPreconditionFailure(t *testing.T) {
	ctx := context.Background()
	loader := &mockSecretLoader{server: domain.ServerSecret{Server: domain.Server{ID: 1, Enabled: false}}}
	checker := NewPreconditionChecker(loader)
	runner := &mockSSHRunner{}
	store := &mockStoreAuditRecorder{}
	executor := NewExecutor(checker, runner, loader, store, &DummyEncryptor{})

	action := testAuthorizedAction(t, 1, "nginx")
	_, err := executor.Execute(ctx, action)
	if err == nil || !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("expected ErrPreconditionFailed when server disabled, got: %v", err)
	}
	if runner.executed {
		t.Fatalf("SSH runner must NOT be called when precondition fails")
	}
}

func TestExecutorFailClosedPreExecutionAudit(t *testing.T) {
	ctx := context.Background()
	loader := &mockSecretLoader{server: domain.ServerSecret{Server: domain.Server{ID: 1, Enabled: true}}}
	checker := NewPreconditionChecker(loader)
	runner := &mockSSHRunner{}
	// Simulate pre-execution audit store failure
	store := &mockStoreAuditRecorder{recordErr: errors.New("database disk I/O error")}
	executor := NewExecutor(checker, runner, loader, store, &DummyEncryptor{})

	action := testAuthorizedAction(t, 1, "nginx")
	_, err := executor.Execute(ctx, action)
	if err == nil || !errors.Is(err, ErrAuditPersistenceFailed) {
		t.Fatalf("expected ErrAuditPersistenceFailed on audit error, got: %v", err)
	}
	// FAIL CLOSED invariant: SSH command MUST NOT execute if pre-audit fails
	if runner.executed {
		t.Fatalf("FAIL CLOSED VIOLATION: SSH runner executed command even though pre-audit log failed to write!")
	}
}

func TestExecutorCommandInjectionDefenses(t *testing.T) {
	ctx := context.Background()
	loader := &mockSecretLoader{server: domain.ServerSecret{Server: domain.Server{ID: 1, Enabled: true}}}
	checker := NewPreconditionChecker(loader)
	runner := &mockSSHRunner{}
	store := &mockStoreAuditRecorder{}
	executor := NewExecutor(checker, runner, loader, store, &DummyEncryptor{})

	dangerousNames := []string{
		"nginx; rm -rf /",
		"app && reboot",
		"$(id)",
	}
	for _, name := range dangerousNames {
		action := testAuthorizedAction(t, 1, name)
		_, err := executor.Execute(ctx, action)
		if err == nil || (!errors.Is(err, ErrPreconditionFailed) && !errors.Is(err, ErrInvalidServiceName)) {
			t.Errorf("expected security rejection for dangerous service name %q, got: %v", name, err)
		}
		if runner.executed {
			t.Errorf("SSH command executed for dangerous input %q!", name)
		}
	}
}

func TestExecutorSuccessPath(t *testing.T) {
	ctx := context.Background()
	loader := &mockSecretLoader{server: domain.ServerSecret{Server: domain.Server{ID: 1, Enabled: true, Host: "192.0.2.100"}}}
	checker := NewPreconditionChecker(loader)
	runner := &mockSSHRunner{result: sshx.CommandResult{ExitCode: 0, Stdout: "Job for nginx.service restarted."}}
	store := &mockStoreAuditRecorder{}
	executor := NewExecutor(checker, runner, loader, store, &DummyEncryptor{})

	action := testAuthorizedAction(t, 1, "nginx")
	result, err := executor.Execute(ctx, action)
	if err != nil {
		t.Fatalf("expected successful execution, got: %v", err)
	}
	if result.Outcome != domain.ActionExecutionSucceeded || !result.ChangedState {
		t.Fatalf("expected succeeded outcome, got %+v", result)
	}
	if !runner.executed || !strings.Contains(runner.lastCmd, "/bin/systemctl restart nginx") {
		t.Fatalf("expected systemctl restart nginx command, got: %q", runner.lastCmd)
	}
	if !store.recorded || !store.updated {
		t.Fatalf("expected audit store record and update to be called")
	}
}
