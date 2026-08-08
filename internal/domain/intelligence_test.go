package domain

import (
	"math"
	"strings"
	"testing"
	"time"
)

func validActionContracts(t *testing.T, now time.Time) (ActionRequest, ActionPolicy, AuthorizationDecision) {
	t.Helper()
	request := ActionRequest{
		RequestID:  "request-1",
		Target:     ActionTarget{ServerID: 7, Environment: "production", ResourceType: "service", Resource: "nginx.service"},
		Type:       ActionRestartService,
		Parameters: []ActionParameter{{Name: "graceful", Type: ActionParameterBoolean, Value: "true"}},
		Reason:     "service is unhealthy",
		Evidence:   []EvidenceReference{{Kind: "alert", Reference: "alert:9", Summary: "health check failed"}},
		Confidence: 0.9,
		Risk:       ActionRiskModerate,
		Scope:      ActionScope{ServerIDs: []int64{7}, Resources: []string{"nginx.service"}},
		Preconditions: []ActionPrecondition{{Kind: "service_state", Resource: "nginx.service",
			ExpectedType: ActionParameterString, ExpectedValue: "failed"}},
		ExpectedResult: "service returns to healthy state",
		RequestedAt:    now,
	}
	policy := ActionPolicy{
		PolicyID: "policy-1", Mode: ActionPolicyHumanApproval,
		AllowedActions: []ActionType{ActionRestartService}, AllowedServerIDs: []int64{7},
		AllowedEnvironments: []string{"production"}, AllowedResourceTypes: []string{"service"},
		ParameterConstraints: []ActionParameterConstraint{{Name: "graceful",
			AllowedTypes: []ActionParameterType{ActionParameterBoolean}, AllowedValues: []string{"true"}}},
		RequiredPermission: "server.service.restart",
		MaximumRisk:        ActionRiskModerate, MaxTargets: 1, MaxConcurrency: 1,
		MaxExecutionsPerWindow: 2, ExecutionWindow: time.Hour, MaxTimeout: time.Minute,
		Rollback: RollbackProhibitIfUnavailable, SafetyRules: []string{"verify-service-state"},
		Verification: ActionVerificationPolicy{Required: true, MaxWait: 2 * time.Minute,
			MaxAttempts: 4, EvidenceKinds: []string{"health", "service_state"}},
	}
	digest, err := ActionRequestDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest, err := ActionPolicyDigest(policy)
	if err != nil {
		t.Fatal(err)
	}
	decision := AuthorizationDecision{
		DecisionID: "decision-1", Approved: true, Reason: "operator approved", Authority: "user:2",
		Mode: ActionPolicyHumanApproval, IntentDigest: digest, PolicyDigest: policyDigest, Replay: AuthorizationOneTime,
		DecidedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	return request, policy, decision
}

func TestValidateActionContractsAndModes(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	request, policy, decision := validActionContracts(t, now)
	if err := ValidateActionRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := ValidateActionPolicy(policy); err != nil {
		t.Fatal(err)
	}
	authorized, err := NewAuthorizedAction("action-1", request, policy, decision, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateAuthorizedAction(authorized, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	for _, mode := range []ActionPolicyMode{ActionPolicyAutonomous, ActionPolicyEmergencyAutonomous} {
		autonomous := policy
		autonomous.Mode = mode
		autonomous.AutonomousConditions = []string{"incident-active-and-target-still-failed"}
		if err := ValidateActionPolicy(autonomous); err != nil {
			t.Fatalf("valid autonomous mode %q rejected: %v", mode, err)
		}
		autonomousDecision := decision
		autonomousDecision.Mode = mode
		autonomousDecision.Authority = "policy:policy-1"
		autonomousDecision.PolicyDigest = decisionDigest(t, autonomous)
		if _, err := NewAuthorizedAction("action-"+string(mode), request, autonomous, autonomousDecision, now.Add(time.Second)); err != nil {
			t.Fatalf("authorized autonomous mode %q rejected: %v", mode, err)
		}
	}

	invalidRequest := request
	invalidRequest.Confidence = math.NaN()
	if err := ValidateActionRequest(invalidRequest); err == nil {
		t.Fatal("non-finite confidence accepted")
	}
	invalidRequest = request
	invalidRequest.Scope.ServerIDs = []int64{8}
	if err := ValidateActionRequest(invalidRequest); err == nil {
		t.Fatal("scope without target accepted")
	}
	invalidRequest = request
	invalidRequest.Parameters = []ActionParameter{{Name: "password", Type: ActionParameterString, Value: "secret"}}
	if err := ValidateActionRequest(invalidRequest); err == nil {
		t.Fatal("credential-like action parameter accepted")
	}
	invalidPolicy := policy
	invalidPolicy.ForbiddenActions = []ActionType{ActionRestartService}
	if err := ValidateActionPolicy(invalidPolicy); err == nil {
		t.Fatal("conflicting action policy accepted")
	}
	deny := policy
	deny.Mode = ActionPolicyDeny
	deny.AllowedActions = nil
	deny.ForbiddenActions = []ActionType{ActionRestartService}
	if err := ValidateActionPolicy(deny); err != nil {
		t.Fatalf("explicit deny policy rejected: %v", err)
	}
}

func TestAuthorizedActionBindsAndCopiesIntent(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	request, policy, decision := validActionContracts(t, now)
	authorized, err := NewAuthorizedAction("action-1", request, policy, decision, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	request.Target.Resource = "postgresql.service"
	request.Scope.ServerIDs[0] = 99
	request.Parameters[0].Value = "false"
	got := authorized.Request()
	if got.Target.Resource != "nginx.service" || got.Scope.ServerIDs[0] != 7 || got.Parameters[0].Value != "true" {
		t.Fatal("authorized action changed through caller-owned request mutation")
	}
	got.Scope.ServerIDs[0] = 88
	if authorized.Request().Scope.ServerIDs[0] != 7 {
		t.Fatal("authorized action accessor exposed mutable internal slices")
	}
	gotPolicy := authorized.Policy()
	gotPolicy.AllowedServerIDs[0] = 88
	if authorized.Policy().AllowedServerIDs[0] != 7 {
		t.Fatal("authorized action accessor exposed mutable policy slices")
	}

	for name, mutate := range map[string]func(*ActionRequest){
		"target": func(value *ActionRequest) {
			value.Target.Resource = "postgresql.service"
			value.Scope.Resources[0] = "postgresql.service"
		},
		"server scope": func(value *ActionRequest) { value.Target.ServerID = 8; value.Scope.ServerIDs[0] = 8 },
		"parameter":    func(value *ActionRequest) { value.Parameters[0].Value = "false" },
		"precondition": func(value *ActionRequest) { value.Preconditions[0].ExpectedValue = "active" },
	} {
		t.Run("reject changed "+name, func(t *testing.T) {
			changed := cloneActionRequest(authorized.Request())
			mutate(&changed)
			if _, err := NewAuthorizedAction("action-1", changed, policy, decision, now.Add(time.Second)); err == nil {
				t.Fatalf("authorization accepted changed %s", name)
			}
		})
	}

	tampered := decision
	tampered.IntentDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := NewAuthorizedAction("action-1", got, policy, tampered, now.Add(time.Second)); err == nil {
		t.Fatal("authorization with a mismatched intent digest accepted")
	}
	tamperedPolicy := policy
	tamperedPolicy.AllowedServerIDs = []int64{7, 8}
	if _, err := NewAuthorizedAction("action-1", got, tamperedPolicy, decision, now.Add(time.Second)); err == nil {
		t.Fatal("authorization with a mismatched policy digest accepted")
	}
	mixedMode := decision
	mixedMode.Mode = ActionPolicyAutonomous
	if _, err := NewAuthorizedAction("action-1", got, policy, mixedMode, now.Add(time.Second)); err == nil {
		t.Fatal("authorization with a mismatched policy mode accepted")
	}
	denied := decision
	denied.Approved = false
	if _, err := NewAuthorizedAction("action-1", got, policy, denied, now.Add(time.Second)); err == nil {
		t.Fatal("denied action accepted")
	}
	if _, err := NewAuthorizedAction("action-1", got, policy, decision, decision.ExpiresAt); err == nil {
		t.Fatal("expired action accepted")
	}
	tooLong := decision
	tooLong.ExpiresAt = tooLong.DecidedAt.Add(MaxAuthorizationTTL + time.Second)
	if _, err := NewAuthorizedAction("action-1", got, policy, tooLong, now.Add(time.Second)); err == nil {
		t.Fatal("unbounded authorization lifetime accepted")
	}
}

func TestAuthorizedActionEnforcesTypedParameterPolicy(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	request, policy, decision := validActionContracts(t, now)
	request.Parameters[0].Value = "false"
	digest, err := ActionRequestDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	decision.IntentDigest = digest
	if _, err := NewAuthorizedAction("action-1", request, policy, decision, now.Add(time.Second)); err == nil {
		t.Fatal("parameter value outside policy constraint accepted")
	}
}

func TestValidateActionResultVerificationAndAudit(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	request, policy, _ := validActionContracts(t, now)
	result := ActionResult{ActionID: "action-1", RequestID: request.RequestID, Outcome: ActionExecutionSucceeded,
		ExecutionSummary: "approved operation completed", ChangedState: true, Rollback: RollbackAvailable,
		RollbackReference: "rollback:1", StartedAt: now.Add(time.Second), FinishedAt: now.Add(2 * time.Second)}
	if err := ValidateActionResult(result); err != nil {
		t.Fatal(err)
	}
	verification := ActionVerification{ActionID: result.ActionID, Outcome: VerificationUnchanged,
		Summary:  "operation succeeded but health remains degraded",
		Evidence: []EvidenceReference{{Kind: "health", Reference: "health:10"}}, VerifiedAt: now.Add(3 * time.Second)}
	if err := ValidateActionVerification(verification); err != nil {
		t.Fatal(err)
	}
	digest, err := ActionRequestDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	audit := ActionAudit{AuditID: "audit-1", ActionID: result.ActionID, Sequence: 1,
		EventType: AuditExecutionCompleted, IncidentReference: "incident:3", ReasoningReference: "reasoning:4",
		Request: request, RequestID: request.RequestID, RequestDigest: digest,
		PolicyID: policy.PolicyID, PolicyDigest: decisionDigest(t, policy),
		Summary: "execution completed", OccurredAt: result.FinishedAt}
	if err := ValidateActionAudit(audit); err != nil {
		t.Fatal(err)
	}
}

func decisionDigest(t *testing.T, policy ActionPolicy) string {
	t.Helper()
	digest, err := ActionPolicyDigest(policy)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestActionCollectionsAreBounded(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	request, _, _ := validActionContracts(t, now)
	request.Evidence = make([]EvidenceReference, MaxActionEvidence+1)
	if err := ValidateActionRequest(request); err == nil {
		t.Fatal("oversized action evidence accepted")
	}
	request, _, _ = validActionContracts(t, now)
	request.Parameters = make([]ActionParameter, MaxActionParameters+1)
	if err := ValidateActionRequest(request); err == nil {
		t.Fatal("oversized action parameters accepted")
	}
}
