package webui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/mcpserver"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
	"github.com/infraforge/infraforge/internal/webui"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestHTTPDashboardAndMCP(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("h", 32))
	dataDir := t.TempDir()
	credentialVault, err := vault.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(ctx, dataDir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	manager := sshx.New(repository)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	toolServer := mcpserver.New(repository, manager, "test", logger)
	mcpHTTP := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return toolServer
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	dashboard := webui.New(repository, manager, "test", "", logger)
	httpServer := httptest.NewServer(dashboard.Handler(mcpHTTP))
	defer httpServer.Close()

	response, err := http.Get(httpServer.URL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status endpoint returned %s", response.Status)
	}
	readyResponse, err := http.Get(httpServer.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer readyResponse.Body.Close()
	if readyResponse.StatusCode != http.StatusOK {
		t.Fatalf("readiness endpoint returned %s", readyResponse.Status)
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "integration-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: httpServer.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 19 {
		t.Fatalf("HTTP MCP returned %d tools, want 19", len(tools.Tools))
	}
}

func TestMetricHistoryEndpointReturnsOnlyRequestedServer(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("y", 32))
	dataDir := t.TempDir()
	credentialVault, err := vault.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(ctx, dataDir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	create := func(name, host string) domain.Server {
		item, createErr := repository.CreateServer(ctx, domain.ServerInput{
			Name: name, Host: host, Port: 22, Username: "infra",
			AuthType: domain.AuthPassword, Password: "test-only-password",
		})
		if createErr != nil {
			t.Fatal(createErr)
		}
		return item
	}
	first := create("history-first", "127.0.0.1")
	second := create("history-second", "127.0.0.2")
	empty := create("history-empty", "127.0.0.3")
	for _, sample := range []domain.MetricSample{
		{ServerID: first.ID, Timestamp: time.Date(2026, 8, 2, 10, 0, 0, 0, time.UTC), CPUUsage: 11, LatencyMS: 7},
		{ServerID: second.ID, Timestamp: time.Date(2026, 8, 2, 10, 1, 0, 0, time.UTC), CPUUsage: 99, LatencyMS: 8},
	} {
		if err := repository.InsertMetricSample(ctx, sample); err != nil {
			t.Fatal(err)
		}
	}
	const adminToken = "history-admin-token-with-at-least-thirty-two-characters"
	dashboard := webui.NewSecure(repository, sshx.New(repository), "test", webui.SecurityOptions{
		AdminToken: adminToken,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	httpServer := httptest.NewServer(dashboard.Handler(http.NotFoundHandler()))
	defer httpServer.Close()

	getHistory := func(serverID int64) []domain.MetricSample {
		request, requestErr := http.NewRequest(http.MethodGet,
			httpServer.URL+"/api/servers/"+strconv.FormatInt(serverID, 10)+"/history?limit=100", nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		request.SetBasicAuth("admin", adminToken)
		response, requestErr := http.DefaultClient.Do(request)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(response.Body)
			t.Fatalf("metric history status=%d body=%s", response.StatusCode, body)
		}
		var payload struct {
			History []domain.MetricSample `json:"history"`
		}
		if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		return payload.History
	}
	history := getHistory(first.ID)
	if len(history) != 1 || history[0].ServerID != first.ID || history[0].CPUUsage != 11 {
		t.Fatalf("first server history = %+v", history)
	}
	if history := getHistory(empty.ID); len(history) != 0 {
		t.Fatalf("empty server history = %+v", history)
	}
	if err := repository.InsertMetricSample(ctx, domain.MetricSample{
		ServerID: first.ID, Timestamp: time.Date(2026, 8, 2, 10, 1, 0, 0, time.UTC),
		CPUUsage: 21, MemoryUsed: 300, MemoryTotal: 1000, NetworkRX: 160, LatencyMS: 9,
	}); err != nil {
		t.Fatal(err)
	}
	metricsURL := httpServer.URL + "/api/servers/" + strconv.FormatInt(first.ID, 10) +
		"/metrics?range=1h&start=2026-08-02T09:59:00Z&end=2026-08-02T10:02:00Z&limit=2"
	request, err := http.NewRequest(http.MethodGet, metricsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth("admin", adminToken)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("metrics status=%d body=%s", response.StatusCode, body)
	}
	var metrics domain.MetricHistory
	if err := json.NewDecoder(response.Body).Decode(&metrics); err != nil {
		t.Fatal(err)
	}
	if metrics.ServerID != first.ID || metrics.Range != "custom" || len(metrics.Points) == 0 || metrics.RawSampleCount != 2 {
		t.Fatalf("metric response = %+v", metrics)
	}
	if !metrics.From.Equal(time.Date(2026, 8, 2, 9, 59, 0, 0, time.UTC)) || !metrics.To.Equal(time.Date(2026, 8, 2, 10, 2, 0, 0, time.UTC)) {
		t.Fatalf("metric boundaries = %s to %s", metrics.From, metrics.To)
	}

	unauthorized, _ := http.NewRequest(http.MethodGet, metricsURL, nil)
	unauthorizedResponse, err := http.DefaultClient.Do(unauthorized)
	if err != nil {
		t.Fatal(err)
	}
	unauthorizedResponse.Body.Close()
	if unauthorizedResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized metrics status=%d", unauthorizedResponse.StatusCode)
	}

	invalid, _ := http.NewRequest(http.MethodGet, httpServer.URL+"/api/servers/"+strconv.FormatInt(first.ID, 10)+"/metrics?range=1h%27%20OR%201=1--", nil)
	invalid.SetBasicAuth("admin", adminToken)
	invalidResponse, err := http.DefaultClient.Do(invalid)
	if err != nil {
		t.Fatal(err)
	}
	invalidResponse.Body.Close()
	if invalidResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsafe range status=%d, want 400", invalidResponse.StatusCode)
	}
}

func TestReadinessFailureIsPublic(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := webui.New(nil, nil, "test", "protected", logger, func() (bool, string) {
		return false, "migration_required"
	})
	request := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response := httptest.NewRecorder()
	server.Handler(http.NotFoundHandler()).ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("got status %d, want 503", response.Code)
	}
	if !strings.Contains(response.Body.String(), "migration_required") {
		t.Fatalf("unexpected readiness body: %s", response.Body.String())
	}
}

func TestOAuthMetadataAndUnavailableEndpointsFailSafely(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := webui.New(nil, nil, "test", "", logger)
	handler := server.Handler(http.NotFoundHandler())
	request := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "refresh_token") || !strings.Contains(response.Body.String(), "revocation_endpoint") {
		t.Fatalf("metadata status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=refresh_token"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("OAuth endpoint without identity status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSeparateAdminMCPAuthenticationAndNetworkAllowlist(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := webui.NewSecure(nil, nil, "test", webui.SecurityOptions{
		AdminToken:      strings.Repeat("a", 40),
		MCPToken:        strings.Repeat("m", 40),
		AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}, logger)
	mcpHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := server.Handler(mcpHandler)

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("admin request without credentials = %d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.SetBasicAuth("admin", strings.Repeat("a", 40))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated admin request = %d, want 200", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 40))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("admin token reached MCP endpoint: status=%d", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("m", 40))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("MCP token request = %d, want 204", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.RemoteAddr = "203.0.113.10:12345"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("disallowed network request = %d, want 403", response.Code)
	}
}

func TestAuthenticatedServerEditAndDelete(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("e", 32))
	dataDir := t.TempDir()
	credentialVault, err := vault.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(ctx, dataDir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	manager := sshx.New(repository)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const adminToken = "admin-token-with-more-than-thirty-two-characters"
	dashboard := webui.NewSecure(repository, manager, "test", webui.SecurityOptions{
		AdminToken:      adminToken,
		MCPToken:        "mcp-token-with-more-than-thirty-two-characters",
		AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}, logger)
	httpServer := httptest.NewServer(dashboard.Handler(http.NotFoundHandler()))
	defer httpServer.Close()

	createBody := []byte(`{
		"name":"editable","host":"127.0.0.1","port":22,"username":"tester",
		"authType":"password","password":"original-password","enabled":true
	}`)
	createResponse := adminRequest(t, httpServer.Client(), http.MethodPost,
		httpServer.URL+"/api/servers", createBody, adminToken, nil)
	defer createResponse.Body.Close()
	if createResponse.StatusCode != http.StatusCreated {
		t.Fatalf("create = %s", createResponse.Status)
	}
	var createdPayload struct {
		Server domain.Server `json:"server"`
	}
	if err := json.NewDecoder(createResponse.Body).Decode(&createdPayload); err != nil {
		t.Fatal(err)
	}

	updateBody := []byte(`{
		"name":"edited","host":"127.0.0.2","port":2222,"username":"operator",
		"authType":"password","keepCredentials":true,"enabled":false
	}`)
	updateResponse := adminRequest(t, httpServer.Client(), http.MethodPut,
		httpServer.URL+"/api/servers/"+strconv.FormatInt(createdPayload.Server.ID, 10),
		updateBody, adminToken, map[string]string{
			"If-Match": strconv.FormatInt(createdPayload.Server.Revision, 10),
		})
	defer updateResponse.Body.Close()
	if updateResponse.StatusCode != http.StatusOK {
		t.Fatalf("update = %s", updateResponse.Status)
	}
	var updatedPayload struct {
		Server domain.Server `json:"server"`
	}
	if err := json.NewDecoder(updateResponse.Body).Decode(&updatedPayload); err != nil {
		t.Fatal(err)
	}
	if updatedPayload.Server.Name != "edited" || updatedPayload.Server.Port != 2222 ||
		updatedPayload.Server.Enabled {
		t.Fatalf("unexpected update result: %+v", updatedPayload.Server)
	}
	storedSecret, err := repository.GetServerSecret(ctx, createdPayload.Server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if storedSecret.Credential != "original-password" {
		t.Fatal("edit did not preserve the encrypted credential")
	}

	deleteResponse := adminRequest(t, httpServer.Client(), http.MethodDelete,
		httpServer.URL+"/api/servers/"+strconv.FormatInt(createdPayload.Server.ID, 10),
		[]byte(`{"name":"edited"}`), adminToken, nil)
	defer deleteResponse.Body.Close()
	if deleteResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("delete = %s", deleteResponse.Status)
	}
	if _, err := repository.GetServer(ctx, createdPayload.Server.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("server still exists after deletion: %v", err)
	}
	events, err := repository.ListAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 3 || events[0].Action != "server_delete" {
		t.Fatalf("CRUD audit events missing: %+v", events)
	}
}

func adminRequest(
	t *testing.T,
	client *http.Client,
	method, url string,
	body []byte,
	token string,
	headers map[string]string,
) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth("admin", token)
	request.Header.Set("X-InfraForge-Request", "1")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}
