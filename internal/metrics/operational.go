package metrics

import (
	"sync/atomic"
)

type OperationalMetrics struct {
	ActionsRequested                  uint64
	ActionsApproved                   uint64
	ActionsRejected                   uint64
	ActionsExecuted                   uint64
	ActionsFailed                     uint64
	ActionVerificationFailures        uint64
	ActionRollbackAttempts            uint64
	PolicyDenials                     uint64
	IncidentsDetected                 uint64
	IncidentsResolved                 uint64
	IncidentsEscalated                uint64
	AutonomyShadowDecisions           uint64
	AutonomyDenied                    uint64
	AutonomyAllowed                   uint64
	AutonomyExecuted                  uint64
	AutonomyCircuitBreakerActivations uint64
}

var DefaultOperational = &OperationalMetrics{}

func (m *OperationalMetrics) IncActionsRequested() {
	atomic.AddUint64(&m.ActionsRequested, 1)
}

func (m *OperationalMetrics) IncActionsApproved() {
	atomic.AddUint64(&m.ActionsApproved, 1)
}

func (m *OperationalMetrics) IncActionsRejected() {
	atomic.AddUint64(&m.ActionsRejected, 1)
}

func (m *OperationalMetrics) IncActionsExecuted() {
	atomic.AddUint64(&m.ActionsExecuted, 1)
}

func (m *OperationalMetrics) IncActionsFailed() {
	atomic.AddUint64(&m.ActionsFailed, 1)
}

func (m *OperationalMetrics) IncActionVerificationFailures() {
	atomic.AddUint64(&m.ActionVerificationFailures, 1)
}

func (m *OperationalMetrics) IncActionRollbackAttempts() {
	atomic.AddUint64(&m.ActionRollbackAttempts, 1)
}

func (m *OperationalMetrics) IncPolicyDenials() {
	atomic.AddUint64(&m.PolicyDenials, 1)
}

func (m *OperationalMetrics) IncIncidentsDetected() {
	atomic.AddUint64(&m.IncidentsDetected, 1)
}

func (m *OperationalMetrics) IncIncidentsResolved() {
	atomic.AddUint64(&m.IncidentsResolved, 1)
}

func (m *OperationalMetrics) IncIncidentsEscalated() {
	atomic.AddUint64(&m.IncidentsEscalated, 1)
}

func (m *OperationalMetrics) IncAutonomyShadowDecisions() {
	atomic.AddUint64(&m.AutonomyShadowDecisions, 1)
}

func (m *OperationalMetrics) IncAutonomyDenied() {
	atomic.AddUint64(&m.AutonomyDenied, 1)
}

func (m *OperationalMetrics) IncAutonomyAllowed() {
	atomic.AddUint64(&m.AutonomyAllowed, 1)
}

func (m *OperationalMetrics) IncAutonomyExecuted() {
	atomic.AddUint64(&m.AutonomyExecuted, 1)
}

func (m *OperationalMetrics) IncAutonomyCircuitBreakerActivations() {
	atomic.AddUint64(&m.AutonomyCircuitBreakerActivations, 1)
}

func (m *OperationalMetrics) Snapshot() map[string]uint64 {
	return map[string]uint64{
		"actions_requested_total":                    atomic.LoadUint64(&m.ActionsRequested),
		"actions_approved_total":                     atomic.LoadUint64(&m.ActionsApproved),
		"actions_rejected_total":                     atomic.LoadUint64(&m.ActionsRejected),
		"actions_executed_total":                     atomic.LoadUint64(&m.ActionsExecuted),
		"actions_failed_total":                       atomic.LoadUint64(&m.ActionsFailed),
		"action_verification_failures_total":         atomic.LoadUint64(&m.ActionVerificationFailures),
		"action_rollback_attempts_total":             atomic.LoadUint64(&m.ActionRollbackAttempts),
		"policy_denials_total":                       atomic.LoadUint64(&m.PolicyDenials),
		"incidents_detected_total":                   atomic.LoadUint64(&m.IncidentsDetected),
		"incidents_resolved_total":                   atomic.LoadUint64(&m.IncidentsResolved),
		"incidents_escalated_total":                  atomic.LoadUint64(&m.IncidentsEscalated),
		"autonomy_shadow_decisions_total":            atomic.LoadUint64(&m.AutonomyShadowDecisions),
		"autonomy_denied_total":                      atomic.LoadUint64(&m.AutonomyDenied),
		"autonomy_allowed_total":                     atomic.LoadUint64(&m.AutonomyAllowed),
		"autonomy_executed_total":                    atomic.LoadUint64(&m.AutonomyExecuted),
		"autonomy_circuit_breaker_activations_total": atomic.LoadUint64(&m.AutonomyCircuitBreakerActivations),
	}
}
