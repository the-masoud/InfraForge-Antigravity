package actions

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type mockStoreReader struct {
	policy domain.ActionPolicy
	optIn  bool
	errGet error
	errOpt error
}

func (m *mockStoreReader) GetActionPolicy(ctx context.Context, policyID string) (domain.ActionPolicy, error) {
	if m.errGet != nil {
		return domain.ActionPolicy{}, m.errGet
	}
	return m.policy, nil
}

func (m *mockStoreReader) IsServerAutonomousRemediationEnabled(ctx context.Context, serverID int64) (bool, error) {
	if m.errOpt != nil {
		return false, m.errOpt
	}
	return m.optIn, nil
}

func TestValidateServiceNameSecurity(t *testing.T) {
	valid := []string{"nginx", "nginx.service", "docker-ce", "redis_server", "app.target", "systemd-journald"}
	for _, name := range valid {
		if err := ValidateServiceName(name); err != nil {
			t.Errorf("expected valid service name %q, got error: %v", name, err)
		}
	}

	invalid := []string{
		"nginx; rm -rf /",
		"app && reboot",
		"$(whoami)",
		"`id`",
		"nginx | grep foo",
		"nginx\nrestart",
		"app user",
		"svc>out",
		"svc<in",
		"\"quoted\"",
		"'singlequoted'",
		"\\escaped",
	}
	for _, name := range invalid {
		if err := ValidateServiceName(name); err == nil {
			t.Errorf("expected security rejection for dangerous service name %q, got nil error", name)
		}
	}
}

func TestPolicyValidatorRules(t *testing.T) {
	ctx := context.Background()
	store := &mockStoreReader{
		policy: domain.ActionPolicy{
			PolicyID:           "policy-restart_service-1",
			Mode:               domain.ActionPolicyHumanApproval,
			AllowedActions:     []domain.ActionType{domain.ActionRestartService},
			AllowedServerIDs:   []int64{1},
			RequiredPermission: "actions.execute",
			MaximumRisk:        domain.ActionRiskModerate,
		},
		optIn: false,
	}
	validator := NewPolicyValidator(store)

	req := domain.ActionRequest{
		RequestID: "req-1",
		Target:    domain.ActionTarget{ServerID: 1, Resource: "nginx.service"},
		Type:      domain.ActionRestartService,
		Parameters: []domain.ActionParameter{
			{Name: "service_name", Type: domain.ActionParameterString, Value: "nginx"},
		},
		Risk:        domain.ActionRiskModerate,
		RequestedAt: time.Now().UTC(),
	}

	// 1. Valid request succeeds
	p, err := validator.ValidatePolicy(ctx, req)
	if err != nil || p.PolicyID == "" {
		t.Fatalf("expected valid policy, got err: %v", err)
	}

	// 2. Unsupported action type denied
	unsupportedReq := req
	unsupportedReq.Type = domain.ActionType("rotate_logs")
	if _, err := validator.ValidatePolicy(ctx, unsupportedReq); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected unsupported action rejection, got err: %v", err)
	}

	// 3. Command injection service name denied
	injectionReq := req
	injectionReq.Parameters = []domain.ActionParameter{
		{Name: "service_name", Type: domain.ActionParameterString, Value: "nginx; cat /etc/passwd"},
	}
	if _, err := validator.ValidatePolicy(ctx, injectionReq); err == nil || !strings.Contains(err.Error(), "forbidden characters") {
		t.Fatalf("expected injection rejection, got err: %v", err)
	}

	// 4. Server ID mismatch denied
	serverMismatchReq := req
	serverMismatchReq.Target.ServerID = 99
	if _, err := validator.ValidatePolicy(ctx, serverMismatchReq); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("expected server mismatch rejection, got err: %v", err)
	}

	// 5. Autonomous mode with opt-in false denied
	autoStore := &mockStoreReader{
		policy: domain.ActionPolicy{
			PolicyID:         "policy-auto",
			Mode:             domain.ActionPolicyAutonomous,
			AllowedActions:   []domain.ActionType{domain.ActionRestartService},
			AllowedServerIDs: []int64{1},
		},
		optIn: false,
	}
	autoValidator := NewPolicyValidator(autoStore)
	if _, err := autoValidator.ValidatePolicy(ctx, req); err == nil || !strings.Contains(err.Error(), "not opted in") {
		t.Fatalf("expected autonomous opt-in rejection, got err: %v", err)
	}
}

func TestSeparationOfDutiesAndDigestBinding(t *testing.T) {
	ctx := context.Background()
	authorizer := NewAuthorizer()

	req := domain.ActionRequest{
		RequestID: "req-100",
		Target:    domain.ActionTarget{ServerID: 10, Resource: "redis.service"},
		Type:      domain.ActionRestartService,
		Parameters: []domain.ActionParameter{
			{Name: "service_name", Type: domain.ActionParameterString, Value: "redis"},
		},
		ExpectedResult: "redis active",
		RequestedAt:    time.Now().UTC(),
	}
	policy := domain.ActionPolicy{
		PolicyID: "policy-redis",
		Mode:     domain.ActionPolicyHumanApproval,
	}

	// 1. Separation of duties: Requester approving own request MUST be rejected
	_, err := authorizer.AuthorizeDecision(ctx, req, policy, "user-operator", "user-operator", "self approval test", domain.ActionPolicyHumanApproval)
	if err == nil || err != ErrSeparationOfDuties {
		t.Fatalf("expected ErrSeparationOfDuties when requester == approver, got %v", err)
	}

	// 2. Different approver succeeds
	decision, err := authorizer.AuthorizeDecision(ctx, req, policy, "user-operator", "user-lead", "approved by lead", domain.ActionPolicyHumanApproval)
	if err != nil {
		t.Fatalf("expected authorization success, got %v", err)
	}
	if decision.IntentDigest == "" || decision.PolicyDigest == "" {
		t.Fatalf("expected non-empty intent and policy digests")
	}

	// 3. Verify digest binding: altering parameter changes intent digest
	alteredReq := req
	alteredReq.Parameters = []domain.ActionParameter{
		{Name: "service_name", Type: domain.ActionParameterString, Value: "mysql"},
	}
	alteredDigest := ComputeIntentDigest(alteredReq)
	if decision.IntentDigest == alteredDigest {
		t.Fatalf("expected digest to change when parameters are altered")
	}
}
