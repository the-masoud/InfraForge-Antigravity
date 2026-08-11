package incidents

import (
	"context"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type mockObserverVerifier struct {
	healthy bool
}

func (m *mockObserverVerifier) CheckServiceStatus(ctx context.Context, serverID int64, serviceName string) (bool, error) {
	return m.healthy, nil
}

func TestPostRemediationObservationPasses(t *testing.T) {
	ctx := context.Background()
	store := newMockIncidentStore(domain.AutonomyActive)
	inc := domain.Incident{
		IncidentID: "inc-obs-pass", ServerID: 1, Resource: "nginx", State: domain.IncidentRemediating,
	}
	_ = store.CreateIncident(ctx, inc)

	observer := NewPostRemediationObserver(store, &mockObserverVerifier{healthy: true}, nil)
	observer.ObserveAsync(ctx, "inc-obs-pass", 50*time.Millisecond)

	time.Sleep(100 * time.Millisecond)
	updated, _ := store.GetIncident(ctx, "inc-obs-pass")
	if updated.State != domain.IncidentResolved {
		t.Fatalf("expected IncidentResolved after successful observation, got %s", updated.State)
	}
}

func TestPostRemediationObservationFailsNotFalselyResolved(t *testing.T) {
	ctx := context.Background()
	store := newMockIncidentStore(domain.AutonomyActive)
	inc := domain.Incident{
		IncidentID: "inc-obs-fail", ServerID: 1, Resource: "nginx", State: domain.IncidentRemediating,
	}
	_ = store.CreateIncident(ctx, inc)

	observer := NewPostRemediationObserver(store, &mockObserverVerifier{healthy: false}, nil)
	observer.ObserveAsync(ctx, "inc-obs-fail", 50*time.Millisecond)

	time.Sleep(100 * time.Millisecond)
	updated, _ := store.GetIncident(ctx, "inc-obs-fail")
	if updated.State != domain.IncidentEscalated {
		t.Fatalf("expected IncidentEscalated when service fails during observation, got %s", updated.State)
	}
}
