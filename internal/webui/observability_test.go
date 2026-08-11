package webui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
)

type observabilityRepository struct{}

func (observabilityRepository) ListServers(context.Context) ([]domain.Server, error) { return nil, nil }
func (observabilityRepository) GetServer(context.Context, int64) (domain.Server, error) {
	return domain.Server{ID: 1, Name: "test", Host: "127.0.0.1", Enabled: true}, nil
}
func (observabilityRepository) GetServerSecret(context.Context, int64) (domain.ServerSecret, error) {
	return domain.ServerSecret{Server: domain.Server{
		ID: 1, Name: "test", Host: "127.0.0.1", Port: 22, Enabled: true,
	}}, nil
}
func (observabilityRepository) CreateServer(context.Context, domain.ServerInput) (domain.Server, error) {
	return domain.Server{}, nil
}
func (observabilityRepository) UpdateServer(context.Context, int64, domain.ServerInput) (domain.Server, error) {
	return domain.Server{}, nil
}
func (observabilityRepository) DeleteServer(context.Context, int64) error { return nil }
func (observabilityRepository) SaveCheck(context.Context, int64, domain.CheckResult) error {
	return nil
}
func (observabilityRepository) AddAudit(context.Context, *int64, string, string, string) {}
func (observabilityRepository) ListAudit(context.Context, int) ([]domain.AuditEvent, error) {
	return nil, nil
}
func (observabilityRepository) CreateActionRequest(context.Context, domain.ActionRequest, string, string) error {
	return nil
}
func (observabilityRepository) GetActionRequest(context.Context, string) (domain.ActionRequest, string, string, error) {
	return domain.ActionRequest{Target: domain.ActionTarget{ServerID: 1}}, "test", "submitted", nil
}
func (observabilityRepository) ListActionRequests(context.Context, int64, int) ([]domain.ActionRequest, error) {
	return nil, nil
}
func (observabilityRepository) SaveActionApproval(context.Context, domain.AuthorizationDecision, string, string) error {
	return nil
}
func (observabilityRepository) UpdateActionRequestStatus(context.Context, string, string) error {
	return nil
}
func (observabilityRepository) RejectActionRequest(context.Context, string, string, string) error {
	return nil
}
func (observabilityRepository) SetServerAutonomousRemediation(context.Context, int64, bool) error {
	return nil
}
func (observabilityRepository) ListIncidents(context.Context, int64, int) ([]domain.Incident, error) {
	return nil, nil
}
func (observabilityRepository) GetIncident(context.Context, string) (domain.Incident, error) {
	return domain.Incident{}, nil
}
func (observabilityRepository) GetIncidentTimeline(context.Context, string) ([]domain.TimelineEvent, error) {
	return nil, nil
}
func (observabilityRepository) GetServerAutonomyMode(context.Context, int64) (domain.AutonomyMode, error) {
	return domain.AutonomyOff, nil
}
func (observabilityRepository) SetServerAutonomyMode(context.Context, int64, domain.AutonomyMode) error {
	return nil
}
func (observabilityRepository) IsServerAutonomousRemediationEnabled(context.Context, int64) (bool, error) {
	return false, nil
}
func (observabilityRepository) ResetServerAutonomySuspension(context.Context, int64) error {
	return nil
}
func (observabilityRepository) ListMaintenanceWindows(context.Context, int64) ([]domain.MaintenanceWindow, error) {
	return nil, nil
}
func (observabilityRepository) CreateMaintenanceWindow(context.Context, domain.MaintenanceWindow) error {
	return nil
}
func (observabilityRepository) DeleteMaintenanceWindow(context.Context, string) error {
	return nil
}
func (observabilityRepository) ListTriggerRules(context.Context) ([]domain.TriggerRule, error) {
	return nil, nil
}
func (observabilityRepository) CreateTriggerRule(context.Context, domain.TriggerRule) error {
	return nil
}
func (observabilityRepository) DeleteTriggerRule(context.Context, string) error {
	return nil
}

func TestObservabilityHandlersRequirePermissionAndPolicy(t *testing.T) {
	server := &Server{store: observabilityRepository{}}
	for _, path := range []string{
		"/api/servers/1/status", "/api/servers/1/services", "/api/servers/1/logs", "/api/servers/1/report",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.SetPathValue("id", "1")
		request = request.WithContext(identity.WithActor(request.Context(), domain.Actor{
			Type: "user", ID: 9, Permissions: map[string]bool{},
		}))
		response := httptest.NewRecorder()
		switch {
		case path[len(path)-6:] == "status":
			server.serverStatus(response, request)
		case path[len(path)-8:] == "services":
			server.serverServices(response, request)
		case strings.HasSuffix(path, "logs"):
			server.serverLogs(response, request)
		default:
			server.serverReport(response, request)
		}
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s without permission = %d, want 403", path, response.Code)
		}

		request = httptest.NewRequest(http.MethodGet, path, nil)
		request.SetPathValue("id", "1")
		request = request.WithContext(identity.WithActor(request.Context(), domain.Actor{
			Type: "user", ID: 9, Permissions: map[string]bool{"operations.read": true},
		}))
		response = httptest.NewRecorder()
		switch {
		case path[len(path)-6:] == "status":
			server.serverStatus(response, request)
		case path[len(path)-8:] == "services":
			server.serverServices(response, request)
		case strings.HasSuffix(path, "logs"):
			server.serverLogs(response, request)
		default:
			server.serverReport(response, request)
		}
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s without policy service = %d, want 503", path, response.Code)
		}
	}
}

func TestLogQueryBoundsAndSensitiveServices(t *testing.T) {
	server := &Server{store: observabilityRepository{}}
	request := httptest.NewRequest(http.MethodGet, "/api/servers/1/logs?lines=201", nil)
	response := httptest.NewRecorder()
	server.serverLogs(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unbounded lines = %d, want 400", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/servers/1/logs?service=sshd", nil)
	response = httptest.NewRecorder()
	server.serverLogs(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("authentication logs = %d, want 403", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/servers/1/logs?sinceMinutes=1441", nil)
	response = httptest.NewRecorder()
	server.serverLogs(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unbounded time range = %d, want 400", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/servers/1/logs?scope=raw", nil)
	response = httptest.NewRecorder()
	server.serverLogs(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unsafe scope = %d, want 400", response.Code)
	}

	for _, query := range []string{"severity=trace", "includeDebug=maybe"} {
		request = httptest.NewRequest(http.MethodGet, "/api/servers/1/logs?"+query, nil)
		response = httptest.NewRecorder()
		server.serverLogs(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid %s = %d, want 400", query, response.Code)
		}
	}

	request = httptest.NewRequest(http.MethodGet, "/api/servers/1/services?category=unknown", nil)
	response = httptest.NewRecorder()
	server.serverServices(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid service category = %d, want 400", response.Code)
	}
}

func TestReportSummariesHaveStableSections(t *testing.T) {
	services := []domain.ServiceStatus{
		{Name: "nginx.service", Category: "web", ActiveState: "active", EnabledState: "enabled"},
		{Name: "postgres.service", Category: "database", ActiveState: "failed", EnabledState: "disabled"},
	}
	serviceSummary := summarizeServices(services)
	if serviceSummary.Total != 2 || serviceSummary.Running != 1 || serviceSummary.Failed != 1 ||
		serviceSummary.Enabled != 1 || serviceSummary.Categories["web"] != 1 {
		t.Fatalf("service summary = %+v", serviceSummary)
	}
	logSummary := summarizeLogs([]domain.JournalEntry{{Priority: "info"}, {Priority: "error"}})
	if logSummary.Count != 2 || logSummary.Scope != "system" || logSummary.Severity["error"] != 1 {
		t.Fatalf("log summary = %+v", logSummary)
	}
}

func TestObservabilitySSHFailuresAreStructuredAndDoNotLeakDetails(t *testing.T) {
	server := &Server{store: observabilityRepository{}}
	for _, test := range []struct {
		name    string
		err     error
		code    int
		apiCode string
	}{
		{name: "timeout", err: context.DeadlineExceeded, code: http.StatusGatewayTimeout, apiCode: "ssh_timeout"},
		{name: "remote failure", err: errors.New("password=must-not-leak"), code: http.StatusBadGateway, apiCode: "ssh_observability_failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/servers/1/status", nil)
			response := httptest.NewRecorder()
			server.observabilityError(response, request, 1, "server_status", test.err)
			if response.Code != test.code || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("response = %d %q", response.Code, response.Header().Get("Content-Type"))
			}
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body["code"] != test.apiCode {
				t.Fatalf("code = %v, want %s", body["code"], test.apiCode)
			}
			if strings.Contains(response.Body.String(), "must-not-leak") {
				t.Fatal("SSH failure response leaked remote stderr")
			}
		})
	}
}
