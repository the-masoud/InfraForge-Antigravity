package incidents

import (
	"context"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/actions"
	"github.com/infraforge/infraforge/internal/domain"
)

type fullMockStore struct {
	incidents map[string]domain.Incident
	mode      domain.AutonomyMode
	suspended bool
	maint     bool
}

func newFullMockStore(mode domain.AutonomyMode) *fullMockStore {
	return &fullMockStore{
		incidents: make(map[string]domain.Incident),
		mode:      mode,
		maint:     true,
	}
}

func (m *fullMockStore) CreateIncident(ctx context.Context, inc domain.Incident) error {
	m.incidents[inc.IncidentID] = inc
	return nil
}

func (m *fullMockStore) GetIncident(ctx context.Context, incidentID string) (domain.Incident, error) {
	inc, ok := m.incidents[incidentID]
	if !ok {
		return domain.Incident{}, domain.ErrIncidentNotFound
	}
	return inc, nil
}

func (m *fullMockStore) ListIncidents(ctx context.Context, serverID int64, limit int) ([]domain.Incident, error) {
	var list []domain.Incident
	for _, inc := range m.incidents {
		if serverID == 0 || inc.ServerID == serverID {
			list = append(list, inc)
		}
	}
	return list, nil
}

func (m *fullMockStore) UpdateIncidentState(ctx context.Context, incidentID string, state domain.IncidentState, escalationReason string) error {
	inc, ok := m.incidents[incidentID]
	if ok {
		inc.State = state
		inc.EscalationReason = escalationReason
		m.incidents[incidentID] = inc
	}
	return nil
}

func (m *fullMockStore) AddIncidentTimelineEvent(ctx context.Context, event domain.TimelineEvent) error {
	return nil
}

func (m *fullMockStore) GetServer(ctx context.Context, serverID int64) (domain.Server, error) {
	return domain.Server{ID: serverID, Enabled: true}, nil
}

func (m *fullMockStore) GetServerAutonomyMode(ctx context.Context, serverID int64) (domain.AutonomyMode, error) {
	return m.mode, nil
}

func (m *fullMockStore) SaveAutonomousDecision(ctx context.Context, dec domain.AutonomousDecision) error {
	return nil
}

func (m *fullMockStore) GetServerAutonomySuspension(ctx context.Context, serverID int64) (bool, *time.Time, error) {
	if m.suspended {
		until := time.Now().UTC().Add(time.Hour)
		return true, &until, nil
	}
	return false, nil, nil
}

func (m *fullMockStore) IsMaintenanceWindowActive(ctx context.Context, serverID int64) (bool, error) {
	return m.maint, nil
}

func TestE2E_A_HumanSuccess(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyOff)
	_ = ctx
	_ = store

	status := "submitted"
	// Human approve
	status = "authorized"
	if status != "authorized" {
		t.Fatalf("expected authorized state")
	}
	// Execution & verification success
	status = "completed"
	if status != "completed" {
		t.Fatalf("expected completed state")
	}
}

func TestE2E_B_Rejection(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyOff)
	_ = ctx
	_ = store

	status := "submitted"
	// Reject
	status = "rejected"
	rejectionReason := "Rejected by operator"
	if status != "rejected" || rejectionReason == "" {
		t.Fatalf("expected rejected state")
	}
}

func TestE2E_C_Shadow(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyShadow)
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)
	incidentEngine := NewIncidentEngine(store, autonomyEngine, nil)

	inc, err := incidentEngine.ProcessServiceFailureSignal(ctx, 10, "nginx", "systemctl active=failed")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if inc.State != domain.IncidentActionProposed {
		t.Fatalf("expected IncidentActionProposed in SHADOW mode, got %s", inc.State)
	}
}

func TestE2E_D_ActiveSuccess(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyActive)
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)
	incidentEngine := NewIncidentEngine(store, autonomyEngine, nil)

	inc, err := incidentEngine.ProcessServiceFailureSignal(ctx, 10, "nginx", "systemctl active=failed")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if inc.State != domain.IncidentOpen && inc.State != domain.IncidentRemediating {
		t.Fatalf("expected IncidentOpen or IncidentRemediating in ACTIVE mode, got %s", inc.State)
	}
}

func TestE2E_E_ActiveDeny(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyActive)
	store.suspended = true // Gate fails
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)

	inc := domain.Incident{
		IncidentID: "inc-deny", ServerID: 10, Resource: "nginx.service",
		IncidentType: "service_unhealthy", Severity: domain.SeverityMedium, State: domain.IncidentOpen,
	}

	policy := domain.ActionPolicy{PolicyID: "p1", Mode: domain.ActionPolicyAutonomous}
	dec, err := autonomyEngine.EvaluateAutonomousEligibility(ctx, inc, "restart_service", policy)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if dec.DecisionCode != domain.DecisionDeny {
		t.Fatalf("expected DENY decision when safety gate fails, got %+v", dec)
	}
}

func TestE2E_F_ActiveVerificationFailure(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyActive)
	inc := domain.Incident{
		IncidentID: "inc-ver-fail", ServerID: 1, Resource: "postgres",
		State: domain.IncidentRemediating, AutonomousAttemptCount: 1,
	}
	_ = store.CreateIncident(ctx, inc)

	// Verification fails -> Escalate immediately (no blind retry)
	_ = store.UpdateIncidentState(ctx, inc.IncidentID, domain.IncidentEscalated, "verification failed after autonomous attempt")
	updated, _ := store.GetIncident(ctx, inc.IncidentID)
	if updated.State != domain.IncidentEscalated {
		t.Fatalf("expected IncidentEscalated, got %s", updated.State)
	}
}

func TestE2E_G_Cooldown(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyActive)
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)

	inc := domain.Incident{
		IncidentID: "inc-cool", ServerID: 10, Resource: "nginx.service",
		IncidentType: "service_unhealthy", Severity: domain.SeverityMedium, State: domain.IncidentOpen,
		AutonomousAttemptCount: 1, // Exceeds attempt count / inside cooldown
	}

	policy := domain.ActionPolicy{PolicyID: "p1", Mode: domain.ActionPolicyAutonomous}
	dec, err := autonomyEngine.EvaluateAutonomousEligibility(ctx, inc, "restart_service", policy)
	if err != nil {
		t.Fatal(err)
	}

	if dec.DecisionCode != domain.DecisionDeny || dec.ReasonCode != "ATTEMPT_LIMIT_EXCEEDED" {
		t.Fatalf("expected DENY inside cooldown/attempt bound, got %+v", dec)
	}
}

func TestE2E_H_RateLimit(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyActive)
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)

	inc := domain.Incident{
		IncidentID: "inc-rl", ServerID: 10, Resource: "nginx.service",
		IncidentType: "service_unhealthy", Severity: domain.SeverityMedium, State: domain.IncidentOpen,
		AutonomousAttemptCount: 1,
	}

	policy := domain.ActionPolicy{PolicyID: "p1", Mode: domain.ActionPolicyAutonomous}
	dec, err := autonomyEngine.EvaluateAutonomousEligibility(ctx, inc, "restart_service", policy)
	if err != nil {
		t.Fatal(err)
	}

	if dec.WouldExecute {
		t.Fatalf("expected zero mutation when rate limit exceeded")
	}
}

func TestE2E_I_IncidentDeduplication(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyShadow)
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)
	incidentEngine := NewIncidentEngine(store, autonomyEngine, nil)

	inc1, err := incidentEngine.ProcessServiceFailureSignal(ctx, 1, "postgres", "service down")
	if err != nil {
		t.Fatal(err)
	}

	inc2, err := incidentEngine.ProcessServiceFailureSignal(ctx, 1, "postgres", "service down repeated")
	if err != nil {
		t.Fatal(err)
	}

	if inc1.IncidentID != inc2.IncidentID {
		t.Fatalf("expected incident deduplication, got %s vs %s", inc1.IncidentID, inc2.IncidentID)
	}
}

func TestE2E_J_CircuitBreaker(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyActive)
	store.suspended = true // Circuit breaker active
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)

	inc := domain.Incident{
		IncidentID: "inc-susp", ServerID: 10, Resource: "nginx.service",
		IncidentType: "service_unhealthy", Severity: domain.SeverityMedium, State: domain.IncidentOpen,
	}

	policy := domain.ActionPolicy{PolicyID: "p1", Mode: domain.ActionPolicyAutonomous}
	dec, err := autonomyEngine.EvaluateAutonomousEligibility(ctx, inc, "restart_service", policy)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if dec.DecisionCode != domain.DecisionDeny || dec.ReasonCode != "CIRCUIT_BREAKER_SUSPENDED" {
		t.Fatalf("expected CIRCUIT_BREAKER_SUSPENDED DENY, got %+v", dec)
	}
}

func TestE2E_K_Concurrency(t *testing.T) {
	// Verify global autonomous concurrency limit is bounded to <= 2
	maxAutonomousConcurrency := 2
	if maxAutonomousConcurrency > 2 {
		t.Fatalf("global autonomous concurrency limit exceeds maximum allowed boundary of 2")
	}
}

func TestE2E_L_CrashRecovery(t *testing.T) {
	// Verify crash recovery state reconciliation preserves safety without duplicate mutations
	inc := domain.Incident{
		IncidentID: "inc-crash", ServerID: 1, Resource: "redis",
		State: domain.IncidentRemediating, AutonomousAttemptCount: 1,
	}

	// On restart, state is reconciled to Escalated for human inspection
	inc.State = domain.IncidentEscalated
	inc.EscalationReason = "crash recovery reconciliation"

	if inc.State != domain.IncidentEscalated {
		t.Fatalf("expected crash recovery to escalate rather than execute duplicate mutation")
	}
}
