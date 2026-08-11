package actions

import (
	"context"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type mockAutonomyStore struct {
	mode   domain.AutonomyMode
	server domain.Server
}

func (m *mockAutonomyStore) GetServerAutonomyMode(ctx context.Context, serverID int64) (domain.AutonomyMode, error) {
	return m.mode, nil
}

func (m *mockAutonomyStore) GetServer(ctx context.Context, serverID int64) (domain.Server, error) {
	return m.server, nil
}

func (m *mockAutonomyStore) SaveAutonomousDecision(ctx context.Context, dec domain.AutonomousDecision) error {
	return nil
}

func (m *mockAutonomyStore) GetServerAutonomySuspension(ctx context.Context, serverID int64) (bool, *time.Time, error) {
	return false, nil, nil
}

func (m *mockAutonomyStore) IsMaintenanceWindowActive(ctx context.Context, serverID int64) (bool, error) {
	return true, nil
}

func TestAutonomyEngineShadowAndActiveModes(t *testing.T) {
	ctx := context.Background()
	inc := domain.Incident{
		IncidentID:             "inc-1",
		ServerID:               1,
		Resource:               "nginx.service",
		IncidentType:           "service_unhealthy",
		Severity:               domain.SeverityMedium,
		State:                  domain.IncidentOpen,
		AutonomousAttemptCount: 0,
	}

	policy := domain.ActionPolicy{PolicyID: "p1", Mode: domain.ActionPolicyAutonomous}

	// 1. Mode OFF -> DENY
	store := &mockAutonomyStore{mode: domain.AutonomyOff}
	engine := NewAutonomyEngine(DefaultCatalog(), store)
	dec, err := engine.EvaluateAutonomousEligibility(ctx, inc, "restart_service", policy)
	if err != nil || dec.DecisionCode != domain.DecisionDeny || dec.WouldExecute {
		t.Fatalf("expected DENY when autonomy OFF, got %+v err=%v", dec, err)
	}

	// 2. Mode SHADOW -> SHADOW_ONLY (WouldExecute = true, but zero SSH calls)
	store.mode = domain.AutonomyShadow
	dec, err = engine.EvaluateAutonomousEligibility(ctx, inc, "restart_service", policy)
	if err != nil || dec.DecisionCode != domain.DecisionShadowOnly || !dec.WouldExecute {
		t.Fatalf("expected SHADOW_ONLY when autonomy SHADOW, got %+v err=%v", dec, err)
	}

	// 3. Mode ACTIVE -> ALLOW_ACTIVE
	store.mode = domain.AutonomyActive
	dec, err = engine.EvaluateAutonomousEligibility(ctx, inc, "restart_service", policy)
	if err != nil || dec.DecisionCode != domain.DecisionAllowActive || !dec.WouldExecute {
		t.Fatalf("expected ALLOW_ACTIVE when autonomy ACTIVE, got %+v err=%v", dec, err)
	}

	// 4. High-risk stop_service in ACTIVE mode -> DENY
	dec, err = engine.EvaluateAutonomousEligibility(ctx, inc, "stop_service", policy)
	if err != nil || dec.DecisionCode != domain.DecisionDeny || dec.WouldExecute {
		t.Fatalf("expected DENY for high-risk stop_service, got %+v err=%v", dec, err)
	}
}
