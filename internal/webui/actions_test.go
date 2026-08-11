package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
)

func TestActionsEndpointsPermissions(t *testing.T) {
	server := &Server{store: observabilityRepository{}}

	// 1. Unauthenticated request to GET /api/servers/1/actions
	req := httptest.NewRequest(http.MethodGet, "/api/servers/1/actions", nil)
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	server.listServerActions(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", rec.Code)
	}

	// 2. Unauthorized actor without actions.read permission
	actorNoPerm := domain.Actor{Type: "user", ID: 1, Permissions: map[string]bool{}}
	req = req.WithContext(identity.WithActor(context.Background(), actorNoPerm))
	rec = httptest.NewRecorder()
	server.listServerActions(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden without actions.read, got %d", rec.Code)
	}

	// 3. Authorized actor with actions.read permission
	actorWithPerm := domain.Actor{Type: "user", ID: 1, Permissions: map[string]bool{"actions.read": true}}
	req = httptest.NewRequest(http.MethodGet, "/api/servers/1/actions", nil)
	req.SetPathValue("id", "1")
	req = req.WithContext(identity.WithActor(context.Background(), actorWithPerm))
	rec = httptest.NewRecorder()
	server.listServerActions(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK with actions.read, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestActionsRequestEndpointValidation(t *testing.T) {
	server := &Server{store: observabilityRepository{}}
	actor := domain.Actor{Type: "user", ID: 1, Permissions: map[string]bool{"actions.request": true}, Username: "op-user"}

	// Invalid command injection service name rejected
	body := `{"action_type":"restart_service","service_name":"nginx; rm -rf /"}`
	req := httptest.NewRequest(http.MethodPost, "/api/servers/1/actions/request", strings.NewReader(body))
	req.SetPathValue("id", "1")
	req = req.WithContext(identity.WithActor(context.Background(), actor))
	rec := httptest.NewRecorder()
	server.requestServerAction(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for command injection, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Valid proposal accepted
	validBody := `{"action_type":"restart_service","service_name":"nginx","reason":"test restart"}`
	req = httptest.NewRequest(http.MethodPost, "/api/servers/1/actions/request", strings.NewReader(validBody))
	req.SetPathValue("id", "1")
	req = req.WithContext(identity.WithActor(context.Background(), actor))
	rec = httptest.NewRecorder()
	server.requestServerAction(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for valid request proposal, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestApproveAndExecuteActionEndpoints(t *testing.T) {
	server := &Server{store: observabilityRepository{}}

	// 1. Separation of duties: Requester cannot approve own action (including case differences "test" vs "TEST")
	requesterActor := domain.Actor{Type: "user", ID: 1, Permissions: map[string]bool{"actions.approve": true}, Username: "TEST"}
	req := httptest.NewRequest(http.MethodPost, "/api/actions/req-1/approve", strings.NewReader(`{"reason":"self approval"}`))
	req.SetPathValue("id", "req-1")
	req = req.WithContext(identity.WithActor(context.Background(), requesterActor))
	rec := httptest.NewRecorder()
	server.approveAction(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on self-approval with case variation, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Different approver with actions.approve permission can approve
	approverActor := domain.Actor{Type: "user", ID: 2, Permissions: map[string]bool{"actions.approve": true}, Username: "lead-operator"}
	req = httptest.NewRequest(http.MethodPost, "/api/actions/req-1/approve", strings.NewReader(`{"reason":"valid approval"}`))
	req.SetPathValue("id", "req-1")
	req = req.WithContext(identity.WithActor(context.Background(), approverActor))
	rec = httptest.NewRecorder()
	server.approveAction(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on valid approval, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Unapproved request in submitted state cannot be executed directly via execute endpoint
	executorActor := domain.Actor{Type: "user", ID: 3, Permissions: map[string]bool{"actions.execute": true}, Username: "exec-operator"}
	req = httptest.NewRequest(http.MethodPost, "/api/actions/req-1/execute", nil)
	req.SetPathValue("id", "req-1")
	req = req.WithContext(identity.WithActor(context.Background(), executorActor))
	rec = httptest.NewRecorder()
	server.executeAction(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request when attempting to execute unapproved submitted request, got %d body=%s", rec.Code, rec.Body.String())
	}
}
