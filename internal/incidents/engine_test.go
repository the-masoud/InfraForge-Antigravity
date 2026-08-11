package incidents

import (
	"context"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/actions"
	"github.com/infraforge/infraforge/internal/domain"
)

type mockIncidentStore struct {
	incidents map[string]domain.Incident
	mode      domain.AutonomyMode
}

func newMockIncidentStore(mode domain.AutonomyMode) *mockIncidentStore {
	return &mockIncidentStore{
		incidents: make(map[string]domain.Incident),
		mode:      mode,
	}
}

func (m *mockIncidentStore) CreateIncident(ctx context.Context, inc domain.Incident) error {
	m.incidents[inc.IncidentID] = inc
	return nil
}

func (m *mockIncidentStore) GetIncident(ctx context.Context, incidentID string) (domain.Incident, error) {
	inc, ok := m.incidents[incidentID]
	if !ok {
		return domain.Incident{}, domain.ErrIncidentNotFound
	}
	return inc, nil
}

func (m *mockIncidentStore) ListIncidents(ctx context.Context, serverID int64, limit int) ([]domain.Incident, error) {
	var list []domain.Incident
	for _, inc := range m.incidents {
		if serverID == 0 || inc.ServerID == serverID {
			list = append(list, inc)
		}
	}
	return list, nil
}

func (m *mockIncidentStore) UpdateIncidentState(ctx context.Context, incidentID string, state domain.IncidentState, escalationReason string) error {
	inc, ok := m.incidents[incidentID]
	if ok {
		inc.State = state
		inc.EscalationReason = escalationReason
		m.incidents[incidentID] = inc
	}
	return nil
}

func (m *mockIncidentStore) AddIncidentTimelineEvent(ctx context.Context, event domain.TimelineEvent) error {
	return nil
}

func (m *mockIncidentStore) GetServer(ctx context.Context, serverID int64) (domain.Server, error) {
	return domain.Server{ID: serverID, Enabled: true}, nil
}

func (m *mockIncidentStore) GetServerAutonomyMode(ctx context.Context, serverID int64) (domain.AutonomyMode, error) {
	return m.mode, nil
}

func (m *mockIncidentStore) SaveAutonomousDecision(ctx context.Context, dec domain.AutonomousDecision) error {
	return nil
}

func (m *mockIncidentStore) GetServerAutonomySuspension(ctx context.Context, serverID int64) (bool, *time.Time, error) {
	return false, nil, nil
}

func (m *mockIncidentStore) IsMaintenanceWindowActive(ctx context.Context, serverID int64) (bool, error) {
	return true, nil
}

func TestIncidentEngineDeduplicationAndShadowMode(t *testing.T) {
	ctx := context.Background()
	store := newMockIncidentStore(domain.AutonomyShadow)
	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), store)

	engine := NewIncidentEngine(store, autonomyEngine, nil)

	// 1. Initial signal creates Incident in SHADOW mode (State -> action_proposed)
	inc1, err := engine.ProcessServiceFailureSignal(ctx, 1, "nginx", "systemctl active=failed")
	if err != nil || inc1.State != domain.IncidentActionProposed {
		t.Fatalf("expected action_proposed state in SHADOW mode, got %+v err=%v", inc1, err)
	}

	// 2. Repeated signal is deduplicated to same incident ID
	inc2, err := engine.ProcessServiceFailureSignal(ctx, 1, "nginx", "systemctl active=failed")
	if err != nil || inc2.IncidentID != inc1.IncidentID {
		t.Fatalf("expected deduplication to incident %s, got %+v", inc1.IncidentID, inc2)
	}
}
