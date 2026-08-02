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
	if len(tools.Tools) != 16 {
		t.Fatalf("HTTP MCP returned %d tools, want 16", len(tools.Tools))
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
