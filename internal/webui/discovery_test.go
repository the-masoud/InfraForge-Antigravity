package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
)

type intelligenceRepository struct{ observabilityRepository }

func (intelligenceRepository) ServerIntelligence(context.Context, int64, int) (domain.ServerIntelligence, error) {
	return domain.ServerIntelligence{Server: domain.Server{ID: 1, Name: "test"}}, nil
}
func (intelligenceRepository) ListInventory(context.Context, int64, domain.DiscoveryCapability, int64, int) ([]domain.InventoryItem, bool, error) {
	return []domain.InventoryItem{{ID: 1, ServerID: 1, Identity: "nginx.service"}}, false, nil
}

func TestDiscoveryEndpointsEnforcePermissionsAndBounds(t *testing.T) {
	server := &Server{store: intelligenceRepository{}}
	request := httptest.NewRequest(http.MethodPost, "/api/servers/1/discover", nil)
	request.SetPathValue("id", "1")
	request = request.WithContext(identity.WithActor(request.Context(), domain.Actor{Type: "user", ID: 1, Permissions: map[string]bool{"servers.read": true}}))
	response := httptest.NewRecorder()
	server.discoverServer(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("discover without operations.write=%d", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/servers/1/inventory/services?limit=99999", nil)
	request.SetPathValue("id", "1")
	request.SetPathValue("scope", "services")
	request = request.WithContext(identity.WithActor(request.Context(), domain.Actor{Type: "user", ID: 1, Permissions: map[string]bool{"servers.read": true}}))
	response = httptest.NewRecorder()
	server.serverInventory(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("bounded inventory status=%d body=%s", response.Code, response.Body.String())
	}
}
