package actions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

var (
	ErrPolicyDenied       = errors.New("action request denied by policy")
	ErrInvalidServiceName = errors.New("invalid or dangerous service name parameter")
	ErrSeparationOfDuties = errors.New("separation of duties violation: requester cannot approve their own action request")
	ErrApprovalExpired    = errors.New("authorization decision has expired")
	ErrAutonomousDisabled = errors.New("autonomous remediation is disabled for target server")
	ErrDigestMismatch     = errors.New("intent or policy digest mismatch")
	ErrUnauthorized       = errors.New("principal lacks required action permission")
)

var validServiceNameRegex = regexp.MustCompile(`^[a-zA-Z0-9_\-\.@]{1,64}$`)

// ValidateServiceName enforces strict service name identity and rejects shell metacharacters.
func ValidateServiceName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("%w: empty service name", ErrInvalidServiceName)
	}
	if !validServiceNameRegex.MatchString(name) {
		return fmt.Errorf("%w: service name %q contains forbidden characters or invalid length", ErrInvalidServiceName, name)
	}
	// Rejection of dangerous patterns
	forbidden := []string{";", "&", "|", "`", "$", "(", ")", "<", ">", "\n", "\r", "\\", "\"", "'", " "}
	for _, char := range forbidden {
		if strings.Contains(name, char) {
			return fmt.Errorf("%w: contains shell metacharacter %q", ErrInvalidServiceName, char)
		}
	}
	return nil
}

// ComputeIntentDigest computes the authoritative SHA-256 hash of ActionRequest parameters.
func ComputeIntentDigest(req domain.ActionRequest) string {
	digest, err := domain.ActionRequestDigest(req)
	if err != nil {
		paramsJSON, _ := json.Marshal(req.Parameters)
		raw := fmt.Sprintf("%d:%s:%s:%s:%s", req.Target.ServerID, req.Type, req.Target.Resource, string(paramsJSON), req.ExpectedResult)
		hash := sha256.Sum256([]byte(raw))
		return "sha256:" + hex.EncodeToString(hash[:])
	}
	return digest
}

// ComputePolicyDigest computes the authoritative SHA-256 hash of ActionPolicy content.
func ComputePolicyDigest(policy domain.ActionPolicy) string {
	digest, err := domain.ActionPolicyDigest(policy)
	if err != nil {
		raw := fmt.Sprintf("%s:%s:%s:%s:%d", policy.PolicyID, policy.Mode, policy.RequiredPermission, policy.MaximumRisk, policy.MaxTimeout)
		hash := sha256.Sum256([]byte(raw))
		return "sha256:" + hex.EncodeToString(hash[:])
	}
	return digest
}

// StoreReader abstracts store methods needed by actions policy engine.
type StoreReader interface {
	GetActionPolicy(ctx context.Context, policyID string) (domain.ActionPolicy, error)
	IsServerAutonomousRemediationEnabled(ctx context.Context, serverID int64) (bool, error)
}

// DefaultPolicyValidator implements PolicyValidator.
type DefaultPolicyValidator struct {
	store StoreReader
}

func NewPolicyValidator(store StoreReader) *DefaultPolicyValidator {
	return &DefaultPolicyValidator{store: store}
}

func (v *DefaultPolicyValidator) ValidatePolicy(ctx context.Context, req domain.ActionRequest) (domain.ActionPolicy, error) {
	// 1. Strict typed action check (restart_service is initial executable surface)
	if req.Type != domain.ActionRestartService {
		return domain.ActionPolicy{}, fmt.Errorf("%w: unsupported or unapproved action type %q", ErrPolicyDenied, req.Type)
	}

	// 2. Parameter validation (service_name)
	serviceName := ""
	for _, p := range req.Parameters {
		if p.Name == "service_name" {
			serviceName = p.Value
			break
		}
	}
	if serviceName == "" && req.Target.Resource != "" {
		serviceName = req.Target.Resource
	}
	if err := ValidateServiceName(serviceName); err != nil {
		return domain.ActionPolicy{}, err
	}

	// 3. Retrieve policy from store or use fail-closed fallback
	policyID := fmt.Sprintf("policy-%s-%d", req.Type, req.Target.ServerID)
	policy, err := v.store.GetActionPolicy(ctx, policyID)
	if err != nil {
		// Default fail-closed policy requiring human approval
		policy = domain.ActionPolicy{
			PolicyID:               policyID,
			Mode:                   domain.ActionPolicyHumanApproval,
			AllowedActions:         []domain.ActionType{domain.ActionRestartService},
			AllowedServerIDs:       []int64{req.Target.ServerID},
			RequiredPermission:     "actions.execute",
			MaximumRisk:            domain.ActionRiskHigh,
			MaxTargets:             1,
			MaxConcurrency:         1,
			MaxExecutionsPerWindow: 5,
			ExecutionWindow:        time.Hour,
			MaxTimeout:             2 * time.Minute,
			Rollback:               domain.RollbackOptional,
			ParameterConstraints:   []domain.ActionParameterConstraint{{Name: "service_name", AllowedTypes: []domain.ActionParameterType{domain.ActionParameterString}}},
			SafetyRules:            []string{"default-safety-rule"},
		}
	}

	// 4. Forbidden actions check
	for _, forbidden := range policy.ForbiddenActions {
		if forbidden == req.Type {
			return domain.ActionPolicy{}, fmt.Errorf("%w: action type %q is explicitly forbidden", ErrPolicyDenied, req.Type)
		}
	}

	// 5. Allowed server check
	if len(policy.AllowedServerIDs) > 0 {
		allowed := false
		for _, id := range policy.AllowedServerIDs {
			if id == req.Target.ServerID {
				allowed = true
				break
			}
		}
		if !allowed {
			return domain.ActionPolicy{}, fmt.Errorf("%w: server ID %d not permitted by policy %s", ErrPolicyDenied, req.Target.ServerID, policy.PolicyID)
		}
	}

	// 6. Autonomous mode check: if policy mode is autonomous, verify server opt-in
	if policy.Mode == domain.ActionPolicyAutonomous || policy.Mode == domain.ActionPolicyEmergencyAutonomous {
		optIn, err := v.store.IsServerAutonomousRemediationEnabled(ctx, req.Target.ServerID)
		if err != nil || !optIn {
			return domain.ActionPolicy{}, fmt.Errorf("%w: server ID %d is not opted in for autonomous remediation", ErrAutonomousDisabled, req.Target.ServerID)
		}
	}

	return policy, nil
}

// DefaultAuthorizer implements Authorizer with strict separation of duties.
type DefaultAuthorizer struct{}

func NewAuthorizer() *DefaultAuthorizer {
	return &DefaultAuthorizer{}
}

func (a *DefaultAuthorizer) Authorize(ctx context.Context, req domain.ActionRequest, policy domain.ActionPolicy) (domain.AuthorizationDecision, error) {
	mode := policy.Mode
	if mode == "" {
		mode = domain.ActionPolicyHumanApproval
	}
	return a.AuthorizeDecision(ctx, req, policy, "system-requester", "system-approver", "policy default authorization", mode)
}

func (a *DefaultAuthorizer) AuthorizeDecision(ctx context.Context, req domain.ActionRequest, policy domain.ActionPolicy, requesterID, approverID, reason string, mode domain.ActionPolicyMode) (domain.AuthorizationDecision, error) {
	// Separation of duties check for human approval mode
	if mode == domain.ActionPolicyHumanApproval {
		if requesterID != "" && approverID != "" && strings.EqualFold(strings.TrimSpace(requesterID), strings.TrimSpace(approverID)) {
			return domain.AuthorizationDecision{}, ErrSeparationOfDuties
		}
	}

	intentDigest := ComputeIntentDigest(req)
	policyDigest := ComputePolicyDigest(policy)
	now := time.Now().UTC()
	expiresAt := now.Add(time.Hour)

	decision := domain.AuthorizationDecision{
		DecisionID:   fmt.Sprintf("dec-%d-%d", req.Target.ServerID, now.UnixNano()),
		Approved:     true,
		Reason:       reason,
		Authority:    approverID,
		Mode:         mode,
		IntentDigest: intentDigest,
		PolicyDigest: policyDigest,
		Replay:       domain.AuthorizationOneTime,
		DecidedAt:    now,
		ExpiresAt:    expiresAt,
	}
	return decision, nil
}
