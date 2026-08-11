package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	MaxIntelligenceTextLength = 2000
	MaxActionEvidence         = 32
	MaxActionScopeTargets     = 100
	MaxActionParameters       = 32
	MaxActionPreconditions    = 32
	MaxActionSafetyRules      = 32
	MaxPolicyValues           = 128
	MaxAuthorizationTTL       = 24 * time.Hour
)

type EvidenceReference struct {
	Kind      string `json:"kind"`
	Reference string `json:"reference"`
	Summary   string `json:"summary,omitempty"`
}

type ActionType string

const (
	ActionRestartService      ActionType = "restart_service"
	ActionRestartContainer    ActionType = "restart_container"
	ActionRotateLogs          ActionType = "rotate_logs"
	ActionCleanTemporaryFiles ActionType = "clean_temporary_files"
	ActionApplyConfiguration  ActionType = "apply_configuration"
	ActionCollectDiagnostics  ActionType = "collect_diagnostics"
	ActionDisableComponent    ActionType = "disable_component"
)

type ActionRisk string

const (
	ActionRiskLow      ActionRisk = "low"
	ActionRiskModerate ActionRisk = "moderate"
	ActionRiskHigh     ActionRisk = "high"
	ActionRiskCritical ActionRisk = "critical"
)

type ActionParameterType string

const (
	ActionParameterString  ActionParameterType = "string"
	ActionParameterNumber  ActionParameterType = "number"
	ActionParameterBoolean ActionParameterType = "boolean"
	ActionParameterJSON    ActionParameterType = "json"
)

// ActionParameter is typed intent data, not a shell command. Parameter names
// that imply credential material are rejected at the contract boundary.
type ActionParameter struct {
	Name  string
	Type  ActionParameterType
	Value string
}

type ActionTarget struct {
	ServerID     int64
	Environment  string
	ResourceType string
	Resource     string
}

type ActionScope struct {
	ServerIDs []int64
	Resources []string
}

type ActionPrecondition struct {
	Kind          string
	Resource      string
	ExpectedType  ActionParameterType
	ExpectedValue string
}

// ActionRequest is an untrusted proposal. It contains typed intent and evidence
// but no executable, shell arguments, credentials, or authorization grant.
type ActionRequest struct {
	RequestID      string
	Target         ActionTarget
	Type           ActionType
	Parameters     []ActionParameter
	Reason         string
	Evidence       []EvidenceReference
	Confidence     float64
	Risk           ActionRisk
	Scope          ActionScope
	Preconditions  []ActionPrecondition
	ExpectedResult string
	RequestedAt    time.Time
}

type ActionPolicyMode string

const (
	ActionPolicyDeny                ActionPolicyMode = "deny"
	ActionPolicyHumanApproval       ActionPolicyMode = "human_approval"
	ActionPolicyAutonomous          ActionPolicyMode = "policy_autonomous"
	ActionPolicyEmergencyAutonomous ActionPolicyMode = "emergency_autonomous"
)

type RollbackPolicy string

const (
	RollbackOptional              RollbackPolicy = "optional"
	RollbackRequired              RollbackPolicy = "required"
	RollbackProhibitIfUnavailable RollbackPolicy = "prohibit_if_unavailable"
)

// ActionPolicy is a bounded policy decision contract. No matching policy is a
// denial; confidence alone never selects an autonomous mode.
type ActionPolicy struct {
	PolicyID               string
	Mode                   ActionPolicyMode
	AllowedActions         []ActionType
	ForbiddenActions       []ActionType
	AllowedServerIDs       []int64
	AllowedEnvironments    []string
	AllowedResourceTypes   []string
	ParameterConstraints   []ActionParameterConstraint
	RequiredPermission     string
	MaximumRisk            ActionRisk
	MaxTargets             int
	MaxConcurrency         int
	MaxExecutionsPerWindow int
	ExecutionWindow        time.Duration
	ValidFrom              *time.Time
	ValidUntil             *time.Time
	MaxTimeout             time.Duration
	Rollback               RollbackPolicy
	StaticRollbackCommand  string
	Verification           ActionVerificationPolicy
	SafetyRules            []string
	AutonomousConditions   []string
}

type ActionParameterConstraint struct {
	Name          string
	AllowedTypes  []ActionParameterType
	AllowedValues []string
}

type ActionVerificationPolicy struct {
	Required      bool
	MaxWait       time.Duration
	MaxAttempts   int
	EvidenceKinds []string
}

type AuthorizationReplayPolicy string

const (
	AuthorizationOneTime    AuthorizationReplayPolicy = "one_time"
	AuthorizationRepeatable AuthorizationReplayPolicy = "repeatable"
)

type AuthorizationDecision struct {
	DecisionID   string
	Approved     bool
	Reason       string
	Authority    string
	Mode         ActionPolicyMode
	IntentDigest string
	PolicyDigest string
	Replay       AuthorizationReplayPolicy
	DecidedAt    time.Time
	ExpiresAt    time.Time
}

// AuthorizedAction is immutable outside this package. Construction deep-copies
// mutable slices and verifies that authorization is bound to the request digest.
type AuthorizedAction struct {
	actionID     string
	request      ActionRequest
	policy       ActionPolicy
	decision     AuthorizationDecision
	policyDigest string
}

func NewAuthorizedAction(actionID string, request ActionRequest, policy ActionPolicy, decision AuthorizationDecision, at time.Time) (AuthorizedAction, error) {
	action := AuthorizedAction{
		actionID:     actionID,
		request:      cloneActionRequest(request),
		policy:       cloneActionPolicy(policy),
		decision:     decision,
		policyDigest: decision.PolicyDigest,
	}
	if err := ValidateAuthorizedAction(action, at); err != nil {
		return AuthorizedAction{}, err
	}
	return action, nil
}

func (action AuthorizedAction) ActionID() string                { return action.actionID }
func (action AuthorizedAction) Request() ActionRequest          { return cloneActionRequest(action.request) }
func (action AuthorizedAction) Policy() ActionPolicy            { return cloneActionPolicy(action.policy) }
func (action AuthorizedAction) Decision() AuthorizationDecision { return action.decision }
func (action AuthorizedAction) PolicyDigest() string            { return action.policyDigest }

type ActionExecutionOutcome string

const (
	ActionExecutionSucceeded ActionExecutionOutcome = "execution_succeeded"
	ActionExecutionFailed    ActionExecutionOutcome = "execution_failed"
	ActionExecutionTimedOut  ActionExecutionOutcome = "execution_timed_out"
	ActionExecutionCancelled ActionExecutionOutcome = "execution_cancelled"
)

type RollbackStatus string

const (
	RollbackUnavailable      RollbackStatus = "unavailable"
	RollbackAvailable        RollbackStatus = "available"
	RollbackAttemptedSuccess RollbackStatus = "attempted_succeeded"
	RollbackAttemptedFailure RollbackStatus = "attempted_failed"
)

// ActionResult describes execution only. It does not claim that an incident or
// infrastructure problem was resolved.
type ActionResult struct {
	ActionID          string
	RequestID         string
	Outcome           ActionExecutionOutcome
	ExecutionSummary  string
	ChangedState      bool
	Rollback          RollbackStatus
	RollbackReference string
	StartedAt         time.Time
	FinishedAt        time.Time
}

type VerificationOutcome string

const (
	VerificationResolved  VerificationOutcome = "resolved"
	VerificationImproved  VerificationOutcome = "improved"
	VerificationUnchanged VerificationOutcome = "unchanged"
	VerificationWorse     VerificationOutcome = "worse"
	VerificationFailed    VerificationOutcome = "verification_failed"
)

// ActionVerification is independent evidence about whether execution improved
// the original problem. It must be produced from newly collected authoritative state.
type ActionVerification struct {
	ActionID   string
	Outcome    VerificationOutcome
	Summary    string
	Evidence   []EvidenceReference
	VerifiedAt time.Time
}

type ActionAuditEventType string

const (
	AuditActionProposed        ActionAuditEventType = "action_proposed"
	AuditPolicyEvaluated       ActionAuditEventType = "policy_evaluated"
	AuditAuthorizationDecided  ActionAuditEventType = "authorization_decided"
	AuditExecutionCompleted    ActionAuditEventType = "execution_completed"
	AuditVerificationCompleted ActionAuditEventType = "verification_completed"
	AuditRollbackCompleted     ActionAuditEventType = "rollback_completed"
	AuditEscalated             ActionAuditEventType = "escalated"
	AuditIncidentOutcome       ActionAuditEventType = "incident_outcome_recorded"
)

type ActionWorkflowOutcome string

const (
	WorkflowPolicyRejected       ActionWorkflowOutcome = "policy_rejected"
	WorkflowAuthorizationDenied  ActionWorkflowOutcome = "authorization_denied"
	WorkflowAuthorizationExpired ActionWorkflowOutcome = "authorization_expired"
	WorkflowStalePrecondition    ActionWorkflowOutcome = "stale_precondition"
	WorkflowExecutionFailed      ActionWorkflowOutcome = "execution_failed"
	WorkflowExecutionTimedOut    ActionWorkflowOutcome = "execution_timed_out"
	WorkflowExecutionSucceeded   ActionWorkflowOutcome = "execution_succeeded"
	WorkflowRollbackFailed       ActionWorkflowOutcome = "rollback_failed"
	WorkflowVerificationFailed   ActionWorkflowOutcome = "verification_failed"
	WorkflowProblemUnchanged     ActionWorkflowOutcome = "action_succeeded_problem_unchanged"
	WorkflowProblemImproved      ActionWorkflowOutcome = "action_succeeded_problem_improved"
	WorkflowIncidentResolved     ActionWorkflowOutcome = "incident_resolved"
)

// ActionAudit is one append-oriented, sanitized link in the complete incident,
// reasoning, authorization, execution, verification, and escalation chain.
type ActionAudit struct {
	AuditID                string
	ActionID               string
	Sequence               int64
	EventType              ActionAuditEventType
	IncidentReference      string
	ReasoningReference     string
	Request                ActionRequest
	RequestID              string
	RequestDigest          string
	PolicyID               string
	PolicyDigest           string
	DecisionID             string
	AuthorizationAuthority string
	AuthorizationAt        *time.Time
	AuthorizationExpiresAt *time.Time
	Outcome                ActionWorkflowOutcome
	ExecutionReference     string
	VerificationReference  string
	RollbackReference      string
	Evidence               []EvidenceReference
	Summary                string
	OccurredAt             time.Time
}

func ActionRequestDigest(request ActionRequest) (string, error) {
	if err := ValidateActionRequest(request); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return "", fmt.Errorf("encode action intent: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func ActionPolicyDigest(policy ActionPolicy) (string, error) {
	if err := ValidateActionPolicy(policy); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		return "", fmt.Errorf("encode action policy: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func ValidateActionRequest(request ActionRequest) error {
	if err := validateIntelligenceToken("request_id", request.RequestID, 128); err != nil {
		return err
	}
	if request.Target.ServerID < 1 {
		return errors.New("action target requires a valid server_id")
	}
	if err := validateIntelligenceToken("resource_type", request.Target.ResourceType, 64); err != nil {
		return err
	}
	if err := validateBoundedText("action target resource", request.Target.Resource, 256, true); err != nil {
		return err
	}
	if request.Target.Environment != "" {
		if err := validateIntelligenceToken("environment", request.Target.Environment, 64); err != nil {
			return err
		}
	}
	if !validActionType(request.Type) {
		return errors.New("action type is unsupported")
	}
	if len(request.Parameters) > MaxActionParameters {
		return fmt.Errorf("action request exceeds %d parameters", MaxActionParameters)
	}
	seenParameters := make(map[string]struct{}, len(request.Parameters))
	for index, parameter := range request.Parameters {
		if err := validateActionParameter(parameter); err != nil {
			return fmt.Errorf("validate action parameter %d: %w", index, err)
		}
		if _, exists := seenParameters[parameter.Name]; exists {
			return fmt.Errorf("action parameter %q is duplicated", parameter.Name)
		}
		seenParameters[parameter.Name] = struct{}{}
	}
	if err := validateBoundedText("action reason", request.Reason, MaxIntelligenceTextLength, true); err != nil {
		return err
	}
	if len(request.Evidence) == 0 || len(request.Evidence) > MaxActionEvidence {
		return fmt.Errorf("action request must contain 1 to %d evidence references", MaxActionEvidence)
	}
	for index, evidence := range request.Evidence {
		if err := ValidateEvidenceReference(evidence); err != nil {
			return fmt.Errorf("validate action evidence %d: %w", index, err)
		}
	}
	if err := validateConfidenceValue(request.Confidence); err != nil {
		return err
	}
	if !validActionRisk(request.Risk) {
		return errors.New("action risk is invalid")
	}
	if len(request.Scope.ServerIDs) == 0 || len(request.Scope.ServerIDs) > MaxActionScopeTargets {
		return fmt.Errorf("action scope must contain 1 to %d servers", MaxActionScopeTargets)
	}
	targetIncluded := false
	seenServers := make(map[int64]struct{}, len(request.Scope.ServerIDs))
	for _, serverID := range request.Scope.ServerIDs {
		if serverID < 1 {
			return errors.New("action scope contains an invalid server_id")
		}
		if _, exists := seenServers[serverID]; exists {
			return errors.New("action scope contains a duplicate server_id")
		}
		seenServers[serverID] = struct{}{}
		targetIncluded = targetIncluded || serverID == request.Target.ServerID
	}
	if !targetIncluded {
		return errors.New("action scope does not include the target server")
	}
	if len(request.Scope.Resources) == 0 || len(request.Scope.Resources) > MaxActionScopeTargets {
		return fmt.Errorf("action scope must contain 1 to %d resources", MaxActionScopeTargets)
	}
	targetResourceIncluded := false
	for _, resource := range request.Scope.Resources {
		if err := validateBoundedText("action scope resource", resource, 256, true); err != nil {
			return err
		}
		targetResourceIncluded = targetResourceIncluded || resource == request.Target.Resource
	}
	if !targetResourceIncluded {
		return errors.New("action scope does not include the target resource")
	}
	if len(request.Preconditions) > MaxActionPreconditions {
		return fmt.Errorf("action request exceeds %d preconditions", MaxActionPreconditions)
	}
	for index, precondition := range request.Preconditions {
		if err := validateActionPrecondition(precondition); err != nil {
			return fmt.Errorf("validate action precondition %d: %w", index, err)
		}
	}
	if err := validateBoundedText("action expected result", request.ExpectedResult, MaxIntelligenceTextLength, true); err != nil {
		return err
	}
	if request.RequestedAt.IsZero() {
		return errors.New("action request time is required")
	}
	return nil
}

func ValidateActionPolicy(policy ActionPolicy) error {
	if err := validateIntelligenceToken("policy_id", policy.PolicyID, 128); err != nil {
		return err
	}
	switch policy.Mode {
	case ActionPolicyDeny, ActionPolicyHumanApproval, ActionPolicyAutonomous, ActionPolicyEmergencyAutonomous:
	default:
		return errors.New("action policy mode is invalid")
	}
	if policy.Mode != ActionPolicyDeny && len(policy.AllowedActions) == 0 {
		return errors.New("permitting action policy requires at least one allowed action")
	}
	if policy.Mode == ActionPolicyDeny && (len(policy.AllowedActions) != 0 || len(policy.ForbiddenActions) == 0) {
		return errors.New("deny policy requires forbidden actions and cannot allow actions")
	}
	if len(policy.AllowedActions) > MaxPolicyValues || len(policy.ForbiddenActions) > MaxPolicyValues {
		return errors.New("action policy action lists exceed their bounds")
	}
	allowed := make(map[ActionType]struct{}, len(policy.AllowedActions))
	for _, action := range policy.AllowedActions {
		if !validActionType(action) {
			return errors.New("action policy contains an unsupported allowed action")
		}
		allowed[action] = struct{}{}
	}
	for _, action := range policy.ForbiddenActions {
		if !validActionType(action) {
			return errors.New("action policy contains an unsupported forbidden action")
		}
		if _, conflict := allowed[action]; conflict {
			return fmt.Errorf("action %q cannot be both allowed and forbidden", action)
		}
	}
	if err := validateBoundedText("required permission", policy.RequiredPermission, 128, true); err != nil {
		return err
	}
	if !validActionRisk(policy.MaximumRisk) {
		return errors.New("action policy maximum risk is invalid")
	}
	if policy.MaxTargets < 1 || policy.MaxTargets > MaxActionScopeTargets {
		return fmt.Errorf("action policy max targets must be between 1 and %d", MaxActionScopeTargets)
	}
	if policy.MaxConcurrency < 1 || policy.MaxConcurrency > policy.MaxTargets {
		return errors.New("action policy max concurrency is invalid")
	}
	if policy.MaxExecutionsPerWindow < 1 || policy.ExecutionWindow <= 0 || policy.ExecutionWindow > 30*24*time.Hour {
		return errors.New("action policy execution frequency limit is invalid")
	}
	if policy.MaxTimeout <= 0 || policy.MaxTimeout > 24*time.Hour {
		return errors.New("action policy timeout must be positive and at most 24 hours")
	}
	if policy.ValidFrom != nil && policy.ValidUntil != nil && !policy.ValidUntil.After(*policy.ValidFrom) {
		return errors.New("action policy validity window is invalid")
	}
	switch policy.Rollback {
	case RollbackOptional, RollbackRequired, RollbackProhibitIfUnavailable:
	default:
		return errors.New("action policy rollback requirement is invalid")
	}
	if policy.Verification.Required {
		if policy.Verification.MaxWait <= 0 || policy.Verification.MaxWait > time.Hour ||
			policy.Verification.MaxAttempts < 1 || policy.Verification.MaxAttempts > 20 ||
			len(policy.Verification.EvidenceKinds) == 0 || len(policy.Verification.EvidenceKinds) > 16 {
			return errors.New("required action verification policy is invalid or unbounded")
		}
	} else if policy.Verification.MaxWait != 0 || policy.Verification.MaxAttempts != 0 ||
		len(policy.Verification.EvidenceKinds) != 0 {
		return errors.New("optional verification policy must not contain an inactive verification plan")
	}
	if len(policy.SafetyRules) == 0 || len(policy.SafetyRules) > MaxActionSafetyRules {
		return fmt.Errorf("action policy must contain 1 to %d safety rules", MaxActionSafetyRules)
	}
	if policy.Mode == ActionPolicyAutonomous || policy.Mode == ActionPolicyEmergencyAutonomous {
		if len(policy.AutonomousConditions) == 0 || len(policy.AutonomousConditions) > MaxActionSafetyRules {
			return errors.New("autonomous action policy requires bounded explicit conditions")
		}
		if (len(policy.AllowedServerIDs) == 0 && len(policy.AllowedEnvironments) == 0) ||
			len(policy.AllowedResourceTypes) == 0 {
			return errors.New("autonomous action policy requires explicit target and resource restrictions")
		}
	}
	if policy.Mode == ActionPolicyEmergencyAutonomous && (policy.MaxTargets != 1 || policy.MaxConcurrency != 1) {
		return errors.New("emergency autonomous policy must target and execute one resource at a time")
	}
	if err := validatePolicyRestrictionLists(policy); err != nil {
		return err
	}
	return nil
}

func ValidateAuthorizedAction(action AuthorizedAction, at time.Time) error {
	if err := validateIntelligenceToken("action_id", action.actionID, 128); err != nil {
		return err
	}
	if err := ValidateActionRequest(action.request); err != nil {
		return err
	}
	if err := ValidateActionPolicy(action.policy); err != nil {
		return err
	}
	if at.IsZero() {
		return errors.New("authorization validation time is required")
	}
	if action.policy.Mode == ActionPolicyDeny || !action.decision.Approved {
		return errors.New("action authorization decision is not approved")
	}
	if err := validateIntelligenceToken("decision_id", action.decision.DecisionID, 128); err != nil {
		return err
	}
	if err := validateBoundedText("authorization authority", action.decision.Authority, 128, true); err != nil {
		return err
	}
	if err := validateBoundedText("authorization reason", action.decision.Reason, MaxIntelligenceTextLength, true); err != nil {
		return err
	}
	if action.decision.Mode != action.policy.Mode {
		return errors.New("authorization mode does not match policy mode")
	}
	if action.decision.Replay != AuthorizationOneTime && action.decision.Replay != AuthorizationRepeatable {
		return errors.New("authorization replay policy is invalid")
	}
	if action.policy.Mode == ActionPolicyEmergencyAutonomous && action.decision.Replay != AuthorizationOneTime {
		return errors.New("emergency autonomous authorization must be one-time")
	}
	if action.decision.DecidedAt.IsZero() || action.decision.ExpiresAt.IsZero() ||
		!action.decision.ExpiresAt.After(action.decision.DecidedAt) || at.Before(action.decision.DecidedAt) ||
		!at.Before(action.decision.ExpiresAt) || action.decision.ExpiresAt.Sub(action.decision.DecidedAt) > MaxAuthorizationTTL {
		return errors.New("action authorization decision is expired or has invalid timestamps")
	}
	digest, err := ActionRequestDigest(action.request)
	if err != nil {
		return err
	}
	if action.decision.IntentDigest != digest {
		return errors.New("authorization is not bound to the requested intent")
	}
	policyDigest, err := ActionPolicyDigest(action.policy)
	if err != nil {
		return err
	}
	if action.decision.PolicyDigest != policyDigest || action.policyDigest != policyDigest {
		return errors.New("authorization is not bound to the evaluated policy")
	}
	if err := validateDigest("policy digest", action.policyDigest); err != nil {
		return err
	}
	if err := validateRequestAgainstPolicy(action.request, action.policy, at); err != nil {
		return err
	}
	return nil
}

func ValidateActionResult(result ActionResult) error {
	if err := validateIntelligenceToken("action_id", result.ActionID, 128); err != nil {
		return err
	}
	if err := validateIntelligenceToken("request_id", result.RequestID, 128); err != nil {
		return err
	}
	switch result.Outcome {
	case ActionExecutionSucceeded, ActionExecutionFailed, ActionExecutionTimedOut, ActionExecutionCancelled:
	default:
		return errors.New("action execution outcome is invalid")
	}
	if err := validateBoundedText("action execution summary", result.ExecutionSummary, MaxIntelligenceTextLength, true); err != nil {
		return err
	}
	if result.StartedAt.IsZero() || result.FinishedAt.IsZero() || result.FinishedAt.Before(result.StartedAt) {
		return errors.New("action result timestamps are invalid")
	}
	switch result.Rollback {
	case RollbackUnavailable, RollbackAvailable, RollbackAttemptedSuccess, RollbackAttemptedFailure:
	default:
		return errors.New("action rollback status is invalid")
	}
	if result.RollbackReference != "" {
		if err := validateBoundedText("rollback reference", result.RollbackReference, 256, true); err != nil {
			return err
		}
	}
	return nil
}

func ValidateActionVerification(verification ActionVerification) error {
	if err := validateIntelligenceToken("action_id", verification.ActionID, 128); err != nil {
		return err
	}
	switch verification.Outcome {
	case VerificationResolved, VerificationImproved, VerificationUnchanged, VerificationWorse, VerificationFailed:
	default:
		return errors.New("action verification outcome is invalid")
	}
	if err := validateBoundedText("verification summary", verification.Summary, MaxIntelligenceTextLength, true); err != nil {
		return err
	}
	if len(verification.Evidence) == 0 || len(verification.Evidence) > MaxActionEvidence {
		return fmt.Errorf("verification must contain 1 to %d evidence references", MaxActionEvidence)
	}
	for _, evidence := range verification.Evidence {
		if err := ValidateEvidenceReference(evidence); err != nil {
			return err
		}
	}
	if verification.VerifiedAt.IsZero() {
		return errors.New("verification time is required")
	}
	return nil
}

func ValidateActionAudit(audit ActionAudit) error {
	if err := validateIntelligenceToken("audit_id", audit.AuditID, 128); err != nil {
		return err
	}
	if err := validateIntelligenceToken("action_id", audit.ActionID, 128); err != nil {
		return err
	}
	if audit.Sequence < 1 {
		return errors.New("action audit sequence must be positive")
	}
	if err := ValidateActionRequest(audit.Request); err != nil {
		return fmt.Errorf("validate action audit request snapshot: %w", err)
	}
	switch audit.EventType {
	case AuditActionProposed, AuditPolicyEvaluated, AuditAuthorizationDecided, AuditExecutionCompleted,
		AuditVerificationCompleted, AuditRollbackCompleted, AuditEscalated, AuditIncidentOutcome:
	default:
		return errors.New("action audit event type is invalid")
	}
	if err := validateIntelligenceToken("request_id", audit.RequestID, 128); err != nil {
		return err
	}
	if err := validateDigest("request digest", audit.RequestDigest); err != nil {
		return err
	}
	requestDigest, err := ActionRequestDigest(audit.Request)
	if err != nil {
		return err
	}
	if audit.RequestID != audit.Request.RequestID || audit.RequestDigest != requestDigest {
		return errors.New("action audit request snapshot does not match its identity or digest")
	}
	for _, reference := range []struct{ name, value string }{
		{"incident reference", audit.IncidentReference}, {"reasoning reference", audit.ReasoningReference},
		{"policy_id", audit.PolicyID}, {"decision_id", audit.DecisionID},
		{"authorization authority", audit.AuthorizationAuthority},
		{"execution reference", audit.ExecutionReference}, {"verification reference", audit.VerificationReference},
		{"rollback reference", audit.RollbackReference},
	} {
		if reference.value != "" {
			if err := validateBoundedText(reference.name, reference.value, 256, true); err != nil {
				return err
			}
		}
	}
	if audit.PolicyDigest != "" {
		if err := validateDigest("audit policy digest", audit.PolicyDigest); err != nil {
			return err
		}
	}
	if audit.AuthorizationAt != nil || audit.AuthorizationExpiresAt != nil {
		if audit.AuthorizationAt == nil || audit.AuthorizationExpiresAt == nil ||
			!audit.AuthorizationExpiresAt.After(*audit.AuthorizationAt) {
			return errors.New("action audit authorization timestamps are incomplete or invalid")
		}
	}
	if len(audit.Evidence) > MaxActionEvidence {
		return fmt.Errorf("action audit exceeds %d evidence references", MaxActionEvidence)
	}
	for _, evidence := range audit.Evidence {
		if err := ValidateEvidenceReference(evidence); err != nil {
			return err
		}
	}
	if err := validateBoundedText("action audit summary", audit.Summary, MaxIntelligenceTextLength, true); err != nil {
		return err
	}
	if audit.OccurredAt.IsZero() {
		return errors.New("action audit occurrence time is required")
	}
	if audit.Outcome != "" && !validWorkflowOutcome(audit.Outcome) {
		return errors.New("action audit workflow outcome is invalid")
	}
	return nil
}

func validateActionParameter(parameter ActionParameter) error {
	if err := validateIntelligenceToken("parameter name", parameter.Name, 64); err != nil {
		return err
	}
	lowerName := strings.ToLower(parameter.Name)
	for _, forbidden := range []string{"password", "secret", "token", "credential", "private_key"} {
		if strings.Contains(lowerName, forbidden) {
			return errors.New("action parameters must not contain credential material")
		}
	}
	return validateTypedActionValue(parameter.Type, parameter.Value)
}

func validateActionPrecondition(precondition ActionPrecondition) error {
	if err := validateIntelligenceToken("precondition kind", precondition.Kind, 64); err != nil {
		return err
	}
	if err := validateBoundedText("precondition resource", precondition.Resource, 256, true); err != nil {
		return err
	}
	return validateTypedActionValue(precondition.ExpectedType, precondition.ExpectedValue)
}

func validateTypedActionValue(valueType ActionParameterType, value string) error {
	if len(value) == 0 || len(value) > MaxIntelligenceTextLength {
		return fmt.Errorf("typed action value must contain 1 to %d characters", MaxIntelligenceTextLength)
	}
	switch valueType {
	case ActionParameterString:
		return nil
	case ActionParameterNumber:
		var number float64
		if err := json.Unmarshal([]byte(value), &number); err != nil || math.IsNaN(number) || math.IsInf(number, 0) {
			return errors.New("action number parameter is invalid")
		}
	case ActionParameterBoolean:
		if value != "true" && value != "false" {
			return errors.New("action boolean parameter is invalid")
		}
	case ActionParameterJSON:
		if !json.Valid([]byte(value)) {
			return errors.New("action JSON parameter is invalid")
		}
	default:
		return errors.New("action parameter type is invalid")
	}
	return nil
}

func validatePolicyRestrictionLists(policy ActionPolicy) error {
	if len(policy.AllowedServerIDs) > MaxPolicyValues || len(policy.AllowedEnvironments) > MaxPolicyValues ||
		len(policy.AllowedResourceTypes) > MaxPolicyValues || len(policy.ParameterConstraints) > MaxPolicyValues ||
		len(policy.AutonomousConditions) > MaxActionSafetyRules {
		return errors.New("action policy restriction list exceeds its bound")
	}
	for _, serverID := range policy.AllowedServerIDs {
		if serverID < 1 {
			return errors.New("action policy contains an invalid server_id")
		}
	}
	for _, values := range [][]string{policy.AllowedEnvironments, policy.AllowedResourceTypes} {
		for _, value := range values {
			if err := validateIntelligenceToken("policy restriction", value, 64); err != nil {
				return err
			}
		}
	}
	seenConstraints := make(map[string]struct{}, len(policy.ParameterConstraints))
	for _, constraint := range policy.ParameterConstraints {
		if err := validateIntelligenceToken("policy parameter", constraint.Name, 64); err != nil {
			return err
		}
		if _, exists := seenConstraints[constraint.Name]; exists {
			return errors.New("action policy contains a duplicate parameter constraint")
		}
		seenConstraints[constraint.Name] = struct{}{}
		if len(constraint.AllowedTypes) == 0 || len(constraint.AllowedTypes) > 4 || len(constraint.AllowedValues) > MaxPolicyValues {
			return errors.New("action policy parameter constraint is invalid")
		}
		for _, valueType := range constraint.AllowedTypes {
			if valueType != ActionParameterString && valueType != ActionParameterNumber &&
				valueType != ActionParameterBoolean && valueType != ActionParameterJSON {
				return errors.New("action policy parameter type is invalid")
			}
		}
		for _, value := range constraint.AllowedValues {
			if err := validateBoundedText("policy parameter value", value, MaxIntelligenceTextLength, true); err != nil {
				return err
			}
		}
	}
	for _, rule := range append(append([]string{}, policy.SafetyRules...), policy.AutonomousConditions...) {
		if err := validateBoundedText("policy safety condition", rule, 256, true); err != nil {
			return err
		}
	}
	for _, kind := range policy.Verification.EvidenceKinds {
		if err := validateIntelligenceToken("verification evidence kind", kind, 64); err != nil {
			return err
		}
	}
	return nil
}

func validateRequestAgainstPolicy(request ActionRequest, policy ActionPolicy, at time.Time) error {
	if policy.ValidFrom != nil && at.Before(*policy.ValidFrom) || policy.ValidUntil != nil && !at.Before(*policy.ValidUntil) {
		return errors.New("action policy is outside its validity window")
	}
	if !containsAction(policy.AllowedActions, request.Type) || containsAction(policy.ForbiddenActions, request.Type) {
		return errors.New("requested action is not allowed by policy")
	}
	if riskRank(request.Risk) > riskRank(policy.MaximumRisk) {
		return errors.New("requested action exceeds policy risk limit")
	}
	if len(request.Scope.ServerIDs) > policy.MaxTargets {
		return errors.New("requested action exceeds the policy target limit")
	}
	if len(policy.AllowedServerIDs) > 0 {
		for _, serverID := range request.Scope.ServerIDs {
			if !containsInt64(policy.AllowedServerIDs, serverID) {
				return errors.New("requested server is outside policy scope")
			}
		}
	}
	if len(policy.AllowedEnvironments) > 0 && !containsString(policy.AllowedEnvironments, request.Target.Environment) {
		return errors.New("requested environment is outside policy scope")
	}
	if len(policy.AllowedResourceTypes) > 0 && !containsString(policy.AllowedResourceTypes, request.Target.ResourceType) {
		return errors.New("requested resource type is outside policy scope")
	}
	for _, parameter := range request.Parameters {
		constraint, found := findParameterConstraint(policy.ParameterConstraints, parameter.Name)
		if !found || !containsParameterType(constraint.AllowedTypes, parameter.Type) ||
			len(constraint.AllowedValues) > 0 && !containsString(constraint.AllowedValues, parameter.Value) {
			return errors.New("requested parameter is outside policy scope")
		}
	}
	return nil
}

func ValidateEvidenceReference(evidence EvidenceReference) error {
	if err := validateIntelligenceToken("evidence_kind", evidence.Kind, 64); err != nil {
		return err
	}
	if err := validateBoundedText("evidence reference", evidence.Reference, 256, true); err != nil {
		return err
	}
	return validateBoundedText("evidence summary", evidence.Summary, MaxIntelligenceTextLength, false)
}

func validateConfidenceValue(value float64) error {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1 {
		return errors.New("confidence must be between 0 and 1")
	}
	return nil
}

func validateIntelligenceToken(field, value string, maximum int) error {
	if strings.TrimSpace(value) == "" || len(value) > maximum {
		return fmt.Errorf("%s is required and must not exceed %d characters", field, maximum)
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' ||
			character == '_' || character == '-' || character == '.' || character == ':' {
			continue
		}
		return fmt.Errorf("%s contains an invalid character", field)
	}
	return nil
}

func validateBoundedText(field, value string, maximum int, required bool) error {
	trimmed := strings.TrimSpace(value)
	if required && trimmed == "" || len(value) > maximum {
		return fmt.Errorf("%s must contain %s%d characters", field, map[bool]string{true: "1 to ", false: "at most "}[required], maximum)
	}
	return nil
}

func validateDigest(field, value string) error {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+sha256.Size*2 {
		return fmt.Errorf("%s must be a SHA-256 digest", field)
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	if err != nil {
		return fmt.Errorf("%s must be a SHA-256 digest", field)
	}
	return nil
}

func validActionType(action ActionType) bool {
	switch action {
	case ActionRestartService, ActionRestartContainer, ActionRotateLogs, ActionCleanTemporaryFiles,
		ActionApplyConfiguration, ActionCollectDiagnostics, ActionDisableComponent:
		return true
	default:
		return false
	}
}

func validActionRisk(risk ActionRisk) bool {
	return riskRank(risk) > 0
}

func riskRank(risk ActionRisk) int {
	switch risk {
	case ActionRiskLow:
		return 1
	case ActionRiskModerate:
		return 2
	case ActionRiskHigh:
		return 3
	case ActionRiskCritical:
		return 4
	default:
		return 0
	}
}

func containsAction(values []ActionType, candidate ActionType) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func containsString(values []string, candidate string) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func containsInt64(values []int64, candidate int64) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func cloneActionRequest(request ActionRequest) ActionRequest {
	request.Parameters = append([]ActionParameter(nil), request.Parameters...)
	request.Evidence = append([]EvidenceReference(nil), request.Evidence...)
	request.Scope.ServerIDs = append([]int64(nil), request.Scope.ServerIDs...)
	request.Scope.Resources = append([]string(nil), request.Scope.Resources...)
	request.Preconditions = append([]ActionPrecondition(nil), request.Preconditions...)
	return request
}

func cloneActionPolicy(policy ActionPolicy) ActionPolicy {
	policy.AllowedActions = append([]ActionType(nil), policy.AllowedActions...)
	policy.ForbiddenActions = append([]ActionType(nil), policy.ForbiddenActions...)
	policy.AllowedServerIDs = append([]int64(nil), policy.AllowedServerIDs...)
	policy.AllowedEnvironments = append([]string(nil), policy.AllowedEnvironments...)
	policy.AllowedResourceTypes = append([]string(nil), policy.AllowedResourceTypes...)
	policy.ParameterConstraints = append([]ActionParameterConstraint(nil), policy.ParameterConstraints...)
	for index := range policy.ParameterConstraints {
		policy.ParameterConstraints[index].AllowedTypes = append([]ActionParameterType(nil), policy.ParameterConstraints[index].AllowedTypes...)
		policy.ParameterConstraints[index].AllowedValues = append([]string(nil), policy.ParameterConstraints[index].AllowedValues...)
	}
	policy.SafetyRules = append([]string(nil), policy.SafetyRules...)
	policy.AutonomousConditions = append([]string(nil), policy.AutonomousConditions...)
	policy.Verification.EvidenceKinds = append([]string(nil), policy.Verification.EvidenceKinds...)
	if policy.ValidFrom != nil {
		value := *policy.ValidFrom
		policy.ValidFrom = &value
	}
	if policy.ValidUntil != nil {
		value := *policy.ValidUntil
		policy.ValidUntil = &value
	}
	return policy
}

func findParameterConstraint(values []ActionParameterConstraint, name string) (ActionParameterConstraint, bool) {
	for _, value := range values {
		if value.Name == name {
			return value, true
		}
	}
	return ActionParameterConstraint{}, false
}

func containsParameterType(values []ActionParameterType, candidate ActionParameterType) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func validWorkflowOutcome(outcome ActionWorkflowOutcome) bool {
	switch outcome {
	case WorkflowPolicyRejected, WorkflowAuthorizationDenied, WorkflowAuthorizationExpired,
		WorkflowStalePrecondition, WorkflowExecutionFailed, WorkflowExecutionTimedOut,
		WorkflowExecutionSucceeded, WorkflowRollbackFailed, WorkflowVerificationFailed,
		WorkflowProblemUnchanged, WorkflowProblemImproved, WorkflowIncidentResolved:
		return true
	default:
		return false
	}
}
