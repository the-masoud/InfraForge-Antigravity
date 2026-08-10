package webui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
	"github.com/infraforge/infraforge/internal/webui"
)

func TestPhase4AuthenticatedAdministrationWorkflow(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("p", 32))
	dir := t.TempDir()
	credentialVault, err := vault.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(ctx, dir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	identityService := identity.New(repository)
	const adminPassword = "test-only-admin-password-42"
	if _, err := identityService.BootstrapAdmin(ctx, "admin", "Administrator", adminPassword); err != nil {
		t.Fatal(err)
	}
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{Name: "admin-target", Host: "127.0.0.1", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "test-only-server-secret", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	dashboard := webui.NewSecure(repository, sshx.New(repository), "test", webui.SecurityOptions{Identity: identityService, Policy: controlpolicy.New(repository), ExternalURL: "http://127.0.0.1"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	httpServer := httptest.NewServer(dashboard.Handler(http.NotFoundHandler()))
	defer httpServer.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}

	var login struct {
		CSRFToken string `json:"csrfToken"`
	}
	phase4Request(t, client, httpServer.URL, "", http.MethodPost, "/api/auth/login", map[string]any{"username": "admin", "password": adminPassword}, http.StatusOK, &login)
	if login.CSRFToken == "" {
		t.Fatal("login did not return a CSRF token")
	}
	request, _ := http.NewRequest(http.MethodPost, httpServer.URL+"/api/users", bytes.NewBufferString(`{}`))
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("mutation without CSRF status=%d", response.StatusCode)
	}

	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/users", map[string]any{"username": "phase4-user", "displayName": "Phase 4", "password": "test-only-user-password-42", "role": "viewer"}, http.StatusCreated, nil)
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/roles", map[string]any{"name": "phase4-role", "description": "test", "permissions": []string{"servers.read", "jobs.read"}}, http.StatusCreated, nil)
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/server-groups", map[string]any{"name": "phase4-group", "serverIds": []int64{server.ID}}, http.StatusCreated, nil)

	var profile struct {
		Profile domain.CredentialProfile `json:"profile"`
	}
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/credential-profiles", map[string]any{"name": "phase4-profile", "authType": "password", "sourceType": "encrypted", "password": "profile-secret-must-not-leak"}, http.StatusCreated, &profile)
	if profile.Profile.ID < 1 {
		t.Fatal("credential profile was not created")
	}
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPut, "/api/servers/"+strconv.FormatInt(server.ID, 10)+"/credential-profile", map[string]any{"profileId": profile.Profile.ID}, http.StatusOK, nil)

	var token struct {
		Secret string `json:"secret"`
	}
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/tokens", map[string]any{"name": "phase4-token", "permissions": []string{"servers.read"}, "serverIds": []int64{server.ID}, "sourceCidrs": []string{"127.0.0.0/8"}, "maxConcurrency": 1, "expiresInDays": 1}, http.StatusCreated, &token)
	if token.Secret == "" {
		t.Fatal("one-time service-token secret was not returned at creation")
	}

	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/policies", domain.Policy{Name: "phase4-check", Effect: "allow", ActorScope: "*", ServerScope: strconv.FormatInt(server.ID, 10), Operation: "server_check", TargetCIDRs: "127.0.0.0/8", Risk: "read", Enabled: true, Priority: 10}, http.StatusCreated, nil)
	var monitor struct {
		Monitor domain.Monitor `json:"monitor"`
	}
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/monitors", domain.Monitor{Name: "phase4-monitor", TargetType: "server", TargetID: server.ID, ScheduleKind: "interval", ScheduleValue: "60s", Timezone: "UTC", TimeoutSeconds: 30}, http.StatusCreated, &monitor)
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/jobs", map[string]any{"name": "phase4-health", "jobType": "health_check", "serverId": server.ID, "spec": map[string]any{"risk": "read", "timeoutSeconds": 30}}, http.StatusAccepted, nil)
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/alert-rules", store.AlertRule{Name: "phase4-alert", MonitorID: monitor.Monitor.ID, Kind: "failures", FailureCount: 1}, http.StatusCreated, nil)
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/api/webhooks", map[string]any{"name": "phase4-webhook", "type": "slack", "url": "http://127.0.0.1/hook", "secret": strings.Repeat("w", 32)}, http.StatusCreated, nil)
	phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodPost, "/oauth/register", map[string]any{"client_name": "phase4-client", "redirect_uris": []string{"http://127.0.0.1/callback"}}, http.StatusCreated, nil)

	for _, path := range []string{"/api/users?limit=1", "/api/tokens?limit=1", "/api/oauth-clients?limit=1", "/api/roles?limit=1", "/api/server-groups?limit=1", "/api/credential-profiles?limit=1", "/api/policies?limit=1", "/api/approvals?limit=1", "/api/monitors?limit=1", "/api/jobs?limit=1", "/api/alert-rules?limit=1", "/api/alerts?limit=1", "/api/webhooks?limit=1", "/api/audit?limit=1"} {
		body := phase4Request(t, client, httpServer.URL, login.CSRFToken, http.MethodGet, path, nil, http.StatusOK, nil)
		if strings.Contains(body, "profile-secret-must-not-leak") || strings.Contains(body, token.Secret) {
			t.Fatalf("management response %s exposed secret material", path)
		}
	}
}

func phase4Request(t *testing.T, client *http.Client, baseURL, csrf, method, path string, input any, expectedStatus int, output any) string {
	t.Helper()
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, baseURL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != expectedStatus {
		t.Fatalf("%s %s status=%d want=%d body=%s", method, path, response.StatusCode, expectedStatus, raw)
	}
	if output != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, output); err != nil {
			t.Fatalf("decode %s %s: %v", method, path, err)
		}
	}
	return string(raw)
}
