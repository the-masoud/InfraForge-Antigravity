package metrics

import (
	"testing"
)

func TestOperationalMetrics(t *testing.T) {
	m := &OperationalMetrics{}
	m.IncActionsRequested()
	m.IncActionsApproved()
	m.IncActionsRejected()
	m.IncActionsExecuted()
	m.IncActionsFailed()
	m.IncActionVerificationFailures()
	m.IncActionRollbackAttempts()
	m.IncPolicyDenials()
	m.IncIncidentsDetected()
	m.IncIncidentsResolved()
	m.IncIncidentsEscalated()
	m.IncAutonomyShadowDecisions()
	m.IncAutonomyDenied()
	m.IncAutonomyAllowed()
	m.IncAutonomyExecuted()
	m.IncAutonomyCircuitBreakerActivations()

	snap := m.Snapshot()
	for key, val := range snap {
		if val != 1 {
			t.Fatalf("expected metric %s = 1, got %d", key, val)
		}
	}
}
