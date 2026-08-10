package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
)

type phase6Repository struct {
	observabilityRepository
	listed bool
}

func (r *phase6Repository) ListLogEvidence(context.Context, int64, int64, int) ([]domain.PersistentLogEvidence, bool, error) {
	r.listed = true
	return nil, false, nil
}
func (*phase6Repository) UpsertLogEvidence(context.Context, domain.PersistentLogEvidence) (domain.PersistentLogEvidence, error) {
	return domain.PersistentLogEvidence{}, nil
}
func (*phase6Repository) PruneLogEvidence(context.Context, time.Time) (int64, error) { return 0, nil }
func (r *phase6Repository) ListRelationships(context.Context, int64, int64, int, bool) ([]domain.InfrastructureRelationship, bool, error) {
	r.listed = true
	return nil, false, nil
}
func (*phase6Repository) GetDiscoverySchedule(context.Context, int64) (domain.DiscoverySchedule, error) {
	return domain.DiscoverySchedule{}, nil
}
func (*phase6Repository) SaveDiscoverySchedule(context.Context, domain.DiscoverySchedule, int64) (domain.DiscoverySchedule, error) {
	return domain.DiscoverySchedule{}, nil
}

func TestPhase6ReadsEnforcePermissionAndServerScope(t *testing.T) {
	repo := &phase6Repository{}
	server := &Server{store: repo}
	request := httptest.NewRequest(http.MethodGet, "/api/servers/2/relationships", nil)
	request.SetPathValue("id", "2")
	request = request.WithContext(identity.WithActor(request.Context(), domain.Actor{Type: "token", ID: 1, Permissions: map[string]bool{"knowledge.relationships.read": true}, ServerIDs: map[int64]bool{1: true}}))
	response := httptest.NewRecorder()
	server.serverRelationships(response, request)
	if response.Code != http.StatusForbidden || repo.listed {
		t.Fatalf("cross-server response=%d listed=%v", response.Code, repo.listed)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/servers/1/log-intelligence", nil)
	request.SetPathValue("id", "1")
	request = request.WithContext(identity.WithActor(request.Context(), domain.Actor{Type: "token", ID: 1, Permissions: map[string]bool{"servers.read": true}, ServerIDs: map[int64]bool{1: true}}))
	response = httptest.NewRecorder()
	server.persistentLogs(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing permission response=%d", response.Code)
	}
}
