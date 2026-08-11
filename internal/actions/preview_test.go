package actions

import (
	"context"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
)

type mockPreviewStore struct {
	server domain.Server
	optIn  bool
}

func (m *mockPreviewStore) GetServer(ctx context.Context, serverID int64) (domain.Server, error) {
	return m.server, nil
}

func (m *mockPreviewStore) IsServerAutonomousRemediationEnabled(ctx context.Context, serverID int64) (bool, error) {
	return m.optIn, nil
}

func TestPreviewEngineDryRunNoMutation(t *testing.T) {
	ctx := context.Background()
	store := &mockPreviewStore{server: domain.Server{ID: 1, Enabled: true}}
	engine := NewPreviewEngine(DefaultCatalog(), nil, store)

	req := domain.ActionRequest{
		Target: domain.ActionTarget{ServerID: 1, ResourceType: "service", Resource: "nginx.service"},
		Type:   domain.ActionRestartService,
		Parameters: []domain.ActionParameter{
			{Name: "service_name", Type: domain.ActionParameterString, Value: "nginx"},
		},
	}

	preview, err := engine.GeneratePreview(ctx, req)
	if err != nil {
		t.Fatalf("unexpected preview error: %v", err)
	}

	if preview.WouldBeDenied {
		t.Fatalf("expected valid dry run preview, got denial: %s", preview.DenialReason)
	}

	if preview.ActionType != "restart_service" || preview.RiskLevel != domain.ActionRiskModerate {
		t.Fatalf("unexpected preview metadata: %+v", preview)
	}
}

func TestPreviewEngineCommandInjectionRejection(t *testing.T) {
	ctx := context.Background()
	store := &mockPreviewStore{server: domain.Server{ID: 1, Enabled: true}}
	engine := NewPreviewEngine(DefaultCatalog(), nil, store)

	req := domain.ActionRequest{
		Target: domain.ActionTarget{ServerID: 1, ResourceType: "service", Resource: "nginx.service"},
		Type:   domain.ActionRestartService,
		Parameters: []domain.ActionParameter{
			{Name: "service_name", Type: domain.ActionParameterString, Value: "nginx; rm -rf /"},
		},
	}

	preview, err := engine.GeneratePreview(ctx, req)
	if err != nil {
		t.Fatalf("unexpected preview error: %v", err)
	}

	if !preview.WouldBeDenied {
		t.Fatal("expected preview to be denied for command injection service name")
	}
}
