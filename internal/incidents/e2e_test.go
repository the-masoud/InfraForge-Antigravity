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

func TestE2EShadowModeZeroSSHMutations(t *testing.T) {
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

func TestE2ECircuitBreakerSuspensionDenial(t *testing.T) {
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

func TestE2EMaintenanceWindowInactiveDenial(t *testing.T) {
	ctx := context.Background()
	store := newFullMockStore(domain.AutonomyActive)
	store.maint = false // Maintenance window inactive
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)

	inc := domain.Incident{
		IncidentID: "inc-maint", ServerID: 10, Resource: "nginx.service",
		IncidentType: "service_unhealthy", Severity: domain.SeverityMedium, State: domain.IncidentOpen,
	}

	policy := domain.ActionPolicy{PolicyID: "p1", Mode: domain.ActionPolicyAutonomous}
	dec, err := autonomyEngine.EvaluateAutonomousEligibility(ctx, inc, "restart_service", policy)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if dec.DecisionCode != domain.DecisionDeny || dec.ReasonCode != "MAINTENANCE_WINDOW_INACTIVE" {
		t.Fatalf("expected MAINTENANCE_WINDOW_INACTIVE DENY, got %+v", dec)
	}
}

func TestE2EIncidentDeduplication(t *testing.T) {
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
