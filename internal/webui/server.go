package webui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/actions"
	"github.com/infraforge/infraforge/internal/discoveryapp"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	metricengine "github.com/infraforge/infraforge/internal/metrics"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/reasoningapp"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
)

//go:embed web/*
var assets embed.FS

type repository interface {
	ListServers(context.Context) ([]domain.Server, error)
	GetServer(context.Context, int64) (domain.Server, error)
	GetServerSecret(context.Context, int64) (domain.ServerSecret, error)
	CreateServer(context.Context, domain.ServerInput) (domain.Server, error)
	UpdateServer(context.Context, int64, domain.ServerInput) (domain.Server, error)
	DeleteServer(context.Context, int64) error
	SaveCheck(context.Context, int64, domain.CheckResult) error
	AddAudit(context.Context, *int64, string, string, string)
	ListAudit(context.Context, int) ([]domain.AuditEvent, error)
	CreateActionRequest(context.Context, domain.ActionRequest, string, string) error
	GetActionRequest(context.Context, string) (domain.ActionRequest, string, string, error)
	ListActionRequests(context.Context, int64, int) ([]domain.ActionRequest, error)
	SaveActionApproval(context.Context, domain.AuthorizationDecision, string, string) error
	UpdateActionRequestStatus(context.Context, string, string) error
	RejectActionRequest(context.Context, string, string, string) error
	SetServerAutonomousRemediation(context.Context, int64, bool) error
	ListIncidents(context.Context, int64, int) ([]domain.Incident, error)
	GetIncident(context.Context, string) (domain.Incident, error)
	GetIncidentTimeline(context.Context, string) ([]domain.TimelineEvent, error)
	GetServerAutonomyMode(context.Context, int64) (domain.AutonomyMode, error)
	SetServerAutonomyMode(context.Context, int64, domain.AutonomyMode) error
	IsServerAutonomousRemediationEnabled(context.Context, int64) (bool, error)
	ResetServerAutonomySuspension(context.Context, int64) error
	ListMaintenanceWindows(context.Context, int64) ([]domain.MaintenanceWindow, error)
	CreateMaintenanceWindow(context.Context, domain.MaintenanceWindow) error
	DeleteMaintenanceWindow(context.Context, string) error
	ListTriggerRules(context.Context) ([]domain.TriggerRule, error)
	CreateTriggerRule(context.Context, domain.TriggerRule) error
	DeleteTriggerRule(context.Context, string) error
}

type Server struct {
	store        repository
	ssh          *sshx.Manager
	version      string
	adminToken   string
	mcpToken     string
	networks     []netip.Prefix
	startedAt    time.Time
	logger       *slog.Logger
	readiness    func() (bool, string)
	identity     *identity.Service
	secureCookie bool
	policy       *controlpolicy.Service
	externalURL  string
	discovery    *discoveryapp.Service
	reasoning    *reasoningapp.Service
	actionEngine *actions.ActionEngine
}

func (s *Server) SetActionEngine(engine *actions.ActionEngine) {
	s.actionEngine = engine
}

type SecurityOptions struct {
	AdminToken      string
	MCPToken        string
	AllowedNetworks []netip.Prefix
	Identity        *identity.Service
	SecureCookie    bool
	Policy          *controlpolicy.Service
	ExternalURL     string
	Discovery       *discoveryapp.Service
	Reasoning       *reasoningapp.Service
	ActionEngine    *actions.ActionEngine
}

func New(
	repository repository,
	sshManager *sshx.Manager,
	version, token string,
	logger *slog.Logger,
	readiness ...func() (bool, string),
) *Server {
	return NewSecure(repository, sshManager, version, SecurityOptions{
		AdminToken: token,
		MCPToken:   token,
	}, logger, readiness...)
}

func NewSecure(
	repository repository,
	sshManager *sshx.Manager,
	version string,
	security SecurityOptions,
	logger *slog.Logger,
	readiness ...func() (bool, string),
) *Server {
	server := &Server{
		store: repository, ssh: sshManager, version: version,
		adminToken: security.AdminToken, mcpToken: security.MCPToken,
		networks:  append([]netip.Prefix(nil), security.AllowedNetworks...),
		startedAt: time.Now(), logger: logger, identity: security.Identity,
		secureCookie: security.SecureCookie,
		policy:       security.Policy,
		externalURL:  strings.TrimRight(security.ExternalURL, "/"),
		discovery:    security.Discovery,
		reasoning:    security.Reasoning,
		actionEngine: security.ActionEngine,
	}
	if len(readiness) > 0 {
		server.readiness = readiness[0]
	}
	return server
}

func (s *Server) Handler(mcpHandler http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "infraforge"})
	})
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("POST /api/auth/login", s.login)
	mux.HandleFunc("POST /api/auth/logout", s.logout)
	mux.HandleFunc("GET /api/auth/me", s.me)
	mux.HandleFunc("POST /api/auth/mfa/begin", s.beginMFA)
	mux.HandleFunc("POST /api/auth/mfa/confirm", s.confirmMFA)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.oauthProtectedResource)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.oauthAuthorizationServer)
	mux.HandleFunc("POST /oauth/register", s.oauthRegister)
	mux.HandleFunc("GET /oauth/authorize", s.oauthAuthorize)
	mux.HandleFunc("POST /oauth/authorize", s.oauthAuthorizeConsent)
	mux.HandleFunc("POST /oauth/token", s.oauthToken)
	mux.HandleFunc("POST /oauth/revoke", s.oauthRevoke)
	mux.Handle("POST /mcp", mcpHandler)
	mux.Handle("GET /mcp", mcpHandler)
	mux.Handle("DELETE /mcp", mcpHandler)
	mux.HandleFunc("GET /api/status", s.status)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /api/servers", s.listServers)
	mux.HandleFunc("POST /api/servers", s.createServer)
	mux.HandleFunc("GET /api/servers/{id}", s.getServer)
	mux.HandleFunc("PUT /api/servers/{id}", s.updateServer)
	mux.HandleFunc("DELETE /api/servers/{id}", s.deleteServer)
	mux.HandleFunc("POST /api/servers/{id}/archive", s.archiveServer)
	mux.HandleFunc("POST /api/servers/{id}/check", s.checkServer)
	mux.HandleFunc("POST /api/servers/{id}/discover", s.discoverServer)
	mux.HandleFunc("GET /api/servers/{id}/intelligence", s.serverIntelligence)
	mux.HandleFunc("GET /api/servers/{id}/reasoning", s.reasoningHistory)
	mux.HandleFunc("POST /api/servers/{id}/reasoning", s.runReasoning)
	mux.HandleFunc("GET /api/servers/{id}/reasoning/{runID}", s.getReasoningRun)
	mux.HandleFunc("GET /api/servers/{id}/inventory/{scope}", s.serverInventory)
	mux.HandleFunc("GET /api/servers/{id}/status", s.serverStatus)
	mux.HandleFunc("GET /api/servers/{id}/services", s.serverServices)
	mux.HandleFunc("GET /api/servers/{id}/logs", s.serverLogs)
	mux.HandleFunc("GET /api/servers/{id}/log-intelligence", s.persistentLogs)
	mux.HandleFunc("POST /api/servers/{id}/log-intelligence/refresh", s.refreshPersistentLogs)
	mux.HandleFunc("GET /api/servers/{id}/relationships", s.serverRelationships)
	mux.HandleFunc("GET /api/servers/{id}/discovery-schedule", s.getDiscoverySchedule)
	mux.HandleFunc("PUT /api/servers/{id}/discovery-schedule", s.updateDiscoverySchedule)
	mux.HandleFunc("POST /api/servers/{id}/actions/request", s.requestServerAction)
	mux.HandleFunc("GET /api/servers/{id}/actions", s.listServerActions)
	mux.HandleFunc("GET /api/actions/{id}", s.getAction)
	mux.HandleFunc("GET /api/actions/catalog", s.listCatalog)
	mux.HandleFunc("POST /api/actions/preview", s.previewAction)
	mux.HandleFunc("POST /api/actions/{id}/approve", s.approveAction)
	mux.HandleFunc("POST /api/actions/{id}/reject", s.rejectAction)
	mux.HandleFunc("POST /api/actions/{id}/execute", s.executeAction)
	mux.HandleFunc("POST /api/servers/{id}/autonomy", s.setServerAutonomy)
	mux.HandleFunc("GET /api/incidents", s.listIncidents)
	mux.HandleFunc("GET /api/incidents/{id}", s.getIncident)
	mux.HandleFunc("GET /api/incidents/{id}/timeline", s.getIncidentTimeline)
	mux.HandleFunc("GET /api/servers/{id}/autonomy-mode", s.getServerAutonomyMode)
	mux.HandleFunc("PUT /api/servers/{id}/autonomy-mode", s.setServerAutonomyMode)
	mux.HandleFunc("POST /api/servers/{id}/autonomy-reset", s.resetServerAutonomySuspension)
	mux.HandleFunc("GET /api/maintenance-windows", s.listMaintenanceWindows)
	mux.HandleFunc("POST /api/maintenance-windows", s.createMaintenanceWindow)
	mux.HandleFunc("DELETE /api/maintenance-windows/{id}", s.deleteMaintenanceWindow)
	mux.HandleFunc("GET /api/trigger-rules", s.listTriggerRules)
	mux.HandleFunc("POST /api/trigger-rules", s.createTriggerRule)
	mux.HandleFunc("DELETE /api/trigger-rules/{id}", s.deleteTriggerRule)

	mux.HandleFunc("GET /actions", s.serveIndex)
	mux.HandleFunc("GET /incidents", s.serveIndex)
	mux.HandleFunc("GET /autonomy", s.serveIndex)
	mux.HandleFunc("GET /maintenance-windows", s.serveIndex)
	mux.HandleFunc("GET /api/servers/{id}/report", s.serverReport)
	mux.HandleFunc("GET /api/audit", s.listAudit)
	mux.HandleFunc("GET /api/users", s.listUsers)
	mux.HandleFunc("POST /api/users", s.createUser)
	mux.HandleFunc("PUT /api/users/{id}", s.updateUser)
	mux.HandleFunc("GET /api/roles", s.listRoles)
	mux.HandleFunc("POST /api/roles", s.createRole)
	mux.HandleFunc("PUT /api/roles/{id}", s.updateRole)
	mux.HandleFunc("DELETE /api/roles/{id}", s.deleteRole)
	mux.HandleFunc("GET /api/permissions", s.listPermissions)
	mux.HandleFunc("GET /api/server-groups", s.listServerGroups)
	mux.HandleFunc("POST /api/server-groups", s.createServerGroup)
	mux.HandleFunc("PUT /api/server-groups/{id}", s.updateServerGroup)
	mux.HandleFunc("DELETE /api/server-groups/{id}", s.deleteServerGroup)
	mux.HandleFunc("GET /api/credential-profiles", s.listCredentialProfiles)
	mux.HandleFunc("POST /api/credential-profiles", s.createCredentialProfile)
	mux.HandleFunc("DELETE /api/credential-profiles/{id}", s.deleteCredentialProfile)
	mux.HandleFunc("PUT /api/servers/{id}/credential-profile", s.assignCredentialProfile)
	mux.HandleFunc("GET /api/oauth-clients", s.listOAuthClients)
	mux.HandleFunc("DELETE /api/oauth-clients/{id}", s.revokeOAuthClient)
	mux.HandleFunc("GET /api/tokens", s.listTokens)
	mux.HandleFunc("POST /api/tokens", s.createToken)
	mux.HandleFunc("DELETE /api/tokens/{id}", s.revokeToken)
	mux.HandleFunc("POST /api/tokens/{id}/rotate", s.rotateToken)
	mux.HandleFunc("GET /api/policies", s.listPolicies)
	mux.HandleFunc("POST /api/policies", s.createPolicy)
	mux.HandleFunc("PUT /api/policies/{id}", s.updatePolicy)
	mux.HandleFunc("DELETE /api/policies/{id}", s.deletePolicy)
	mux.HandleFunc("GET /api/approvals", s.listApprovals)
	mux.HandleFunc("POST /api/approvals", s.requestApproval)
	mux.HandleFunc("POST /api/approvals/{id}/decision", s.decideApproval)
	mux.HandleFunc("GET /api/monitors", s.listMonitors)
	mux.HandleFunc("POST /api/monitors", s.createMonitor)
	mux.HandleFunc("GET /api/monitors/{id}", s.getMonitor)
	mux.HandleFunc("PUT /api/monitors/{id}", s.updateMonitor)
	mux.HandleFunc("DELETE /api/monitors/{id}", s.deleteMonitor)
	mux.HandleFunc("GET /api/servers/{id}/history", s.monitorHistory)
	mux.HandleFunc("GET /api/servers/{id}/metrics", s.serverMetrics)
	mux.HandleFunc("GET /api/jobs", s.listJobs)
	mux.HandleFunc("POST /api/jobs", s.submitJob)
	mux.HandleFunc("POST /api/jobs/{id}/versions", s.createJobVersion)
	mux.HandleFunc("GET /api/jobs/{id}/runs", s.listJobRuns)
	mux.HandleFunc("GET /api/job-runs/{id}", s.getJobRun)
	mux.HandleFunc("POST /api/job-runs/{id}/cancel", s.cancelJobRun)
	mux.HandleFunc("GET /api/alerts", s.listAlerts)
	mux.HandleFunc("POST /api/alert-rules", s.createAlertRule)
	mux.HandleFunc("GET /api/alert-rules", s.listAlertRules)
	mux.HandleFunc("PUT /api/alert-rules/{id}", s.updateAlertRule)
	mux.HandleFunc("DELETE /api/alert-rules/{id}", s.deleteAlertRule)
	mux.HandleFunc("POST /api/webhooks", s.createWebhook)
	mux.HandleFunc("GET /api/webhooks", s.listWebhooks)
	mux.HandleFunc("PUT /api/webhooks/{id}", s.updateWebhook)
	mux.HandleFunc("DELETE /api/webhooks/{id}", s.deleteWebhook)

	webFS, err := fs.Sub(assets, "web")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(webFS))
	mux.Handle("GET /", fileServer)
	return s.recover(s.requestIDs(s.securityHeaders(s.networkAccess(s.authenticate(s.csrf(mux))))))
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	webFS, err := fs.Sub(assets, "web")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	content, err := fs.ReadFile(webFS, "index.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

const sessionCookieName = "infraforge_session"
const csrfCookieName = "infraforge_csrf"

type loginInput struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTP     string `json:"totp"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "authentication_unavailable", "session authentication is unavailable")
		return
	}
	var input loginInput
	if !decodeJSON(w, r, &input) {
		return
	}
	result, err := s.identity.Login(r.Context(), input.Username, input.Password, input.TOTP,
		clientIP(r), r.UserAgent())
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username, password, or MFA code")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: result.SessionToken, Path: "/", HttpOnly: true,
		Secure: s.secureCookie, SameSite: http.SameSiteStrictMode, Expires: result.ExpiresAt,
		MaxAge: int(time.Until(result.ExpiresAt).Seconds()),
	})
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookieName, Value: result.CSRFToken, Path: "/",
		Secure: s.secureCookie, SameSite: http.SameSiteStrictMode, Expires: result.ExpiresAt,
		MaxAge: int(time.Until(result.ExpiresAt).Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"user": result.Actor, "csrfToken": result.CSRFToken,
		"mfaEnrollmentNeeded": result.MFAEnrollmentNeeded,
	})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && s.identity != nil {
		_ = s.identity.Logout(r.Context(), cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/", HttpOnly: true,
		Secure: s.secureCookie, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookieName, Value: "", Path: "/", Secure: s.secureCookie,
		SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	actor, ok := identity.ActorFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "authentication_required", "authentication required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"actor": actor})
}

func (s *Server) beginMFA(w http.ResponseWriter, r *http.Request) {
	actor, ok := identity.ActorFromContext(r.Context())
	if !ok || actor.Type != "user" {
		writeAPIError(w, http.StatusUnauthorized, "authentication_required", "authentication required")
		return
	}
	secret, uri, err := s.identity.BeginTOTP(r.Context(), actor, "InfraForge")
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "mfa_setup_failed", "could not begin MFA enrollment")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "uri": uri})
}

func (s *Server) confirmMFA(w http.ResponseWriter, r *http.Request) {
	actor, ok := identity.ActorFromContext(r.Context())
	if !ok || actor.Type != "user" {
		writeAPIError(w, http.StatusUnauthorized, "authentication_required", "authentication required")
		return
	}
	var input struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if err := s.identity.ConfirmTOTP(r.Context(), actor, input.Code); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_mfa_code", "invalid MFA code")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": true, "reauthenticationRequired": true})
}

func (s *Server) oauthProtectedResource(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.externalURL + "/mcp",
		"authorization_servers":    []string{s.externalURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported": []string{
			"servers.read", "operations.read", "operations.write",
			"jobs.read", "jobs.run",
		},
	})
}

func (s *Server) oauthAuthorizationServer(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.externalURL,
		"authorization_endpoint":                s.externalURL + "/oauth/authorize",
		"token_endpoint":                        s.externalURL + "/oauth/token",
		"revocation_endpoint":                   s.externalURL + "/oauth/revoke",
		"registration_endpoint":                 s.externalURL + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
	})
}

func (s *Server) oauthRegister(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "oauth_unavailable", "OAuth is unavailable")
		return
	}
	var input struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if len(input.RedirectURIs) < 1 || len(input.RedirectURIs) > 5 {
		writeAPIError(w, http.StatusBadRequest, "invalid_redirect_uri", "one to five redirect URIs are required")
		return
	}
	for _, raw := range input.RedirectURIs {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" ||
			(parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackOAuthHost(parsed.Hostname()))) {
			writeAPIError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect URIs require HTTPS except for loopback clients")
			return
		}
	}
	clientID, err := s.identity.RegisterOAuthClient(r.Context(), input.ClientName, input.RedirectURIs)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "registration_failed", "client registration failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id": clientID, "client_name": input.ClientName,
		"redirect_uris": input.RedirectURIs, "token_endpoint_auth_method": "none",
	})
}

func (s *Server) oauthAuthorize(w http.ResponseWriter, r *http.Request) {
	actor, ok := identity.ActorFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "authentication_required", "sign in to authorize this client")
		return
	}
	query := r.URL.Query()
	if query.Get("response_type") != "code" {
		writeAPIError(w, http.StatusBadRequest, "unsupported_response_type", "response_type must be code")
		return
	}
	if _, err := s.identity.ValidateOAuthAuthorization(r.Context(), actor, query.Get("client_id"), query.Get("redirect_uri"), query.Get("code_challenge"), query.Get("code_challenge_method"), query.Get("scope")); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_authorization_request", err.Error())
		return
	}
	allowed, err := s.identity.OAuthConsentAllows(r.Context(), actor, query.Get("client_id"), query.Get("scope"))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "consent_failed", "could not verify OAuth consent")
		return
	}
	if allowed {
		s.completeOAuthAuthorization(w, r, actor, query)
		return
	}
	csrfCookie, err := r.Cookie(csrfCookieName)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, "csrf_failed", "request verification failed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	const page = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Authorize InfraForge client</title><link rel="stylesheet" href="/styles.css"></head><body><main class="auth-shell"><form class="auth-card" method="post" action="/oauth/authorize"><p class="eyebrow">OAUTH CONSENT</p><h1>Authorize client</h1><p>This client requests the following bounded InfraForge permissions:</p><pre>{{.Scope}}</pre>{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}<input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="dialog-footer"><button class="button button-quiet" name="decision" value="deny">Deny</button><button class="button button-primary" name="decision" value="approve">Authorize</button></div></form></main></body></html>`
	tmpl := template.Must(template.New("consent").Parse(page))
	fields := make([]map[string]string, 0, 7)
	for _, name := range []string{"client_id", "redirect_uri", "code_challenge", "code_challenge_method", "scope", "state", "response_type"} {
		fields = append(fields, map[string]string{"Name": name, "Value": query.Get(name)})
	}
	_ = tmpl.Execute(w, map[string]any{"Scope": query.Get("scope"), "CSRF": csrfCookie.Value, "Fields": fields})
}

func (s *Server) oauthAuthorizeConsent(w http.ResponseWriter, r *http.Request) {
	actor, ok := identity.ActorFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "authentication_required", "sign in to authorize this client")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid authorization request")
		return
	}
	csrfHash, _ := r.Context().Value(csrfContextKey{}).(string)
	if !identity.CSRFMatches(r.Form.Get("csrf_token"), csrfHash) {
		writeAPIError(w, http.StatusForbidden, "csrf_failed", "request verification failed")
		return
	}
	values := url.Values{}
	for _, name := range []string{"client_id", "redirect_uri", "code_challenge", "code_challenge_method", "scope", "state", "response_type"} {
		values.Set(name, r.Form.Get(name))
	}
	if values.Get("response_type") != "code" {
		writeAPIError(w, http.StatusBadRequest, "unsupported_response_type", "response_type must be code")
		return
	}
	if _, err := s.identity.ValidateOAuthAuthorization(r.Context(), actor, values.Get("client_id"), values.Get("redirect_uri"), values.Get("code_challenge"), values.Get("code_challenge_method"), values.Get("scope")); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_authorization_request", err.Error())
		return
	}
	if r.Form.Get("decision") != "approve" {
		redirect, _ := url.Parse(values.Get("redirect_uri"))
		query := redirect.Query()
		query.Set("error", "access_denied")
		query.Set("state", values.Get("state"))
		redirect.RawQuery = query.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusFound)
		return
	}
	if err := s.identity.SaveOAuthConsent(r.Context(), actor, values.Get("client_id"), values.Get("scope")); err != nil {
		writeAPIError(w, http.StatusBadRequest, "consent_failed", err.Error())
		return
	}
	s.completeOAuthAuthorization(w, r, actor, values)
}

func (s *Server) completeOAuthAuthorization(w http.ResponseWriter, r *http.Request, actor domain.Actor, query url.Values) {
	code, err := s.identity.AuthorizeOAuth(r.Context(), actor, query.Get("client_id"), query.Get("redirect_uri"), query.Get("code_challenge"), query.Get("code_challenge_method"), query.Get("scope"))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "authorization_failed", err.Error())
		return
	}
	redirect, _ := url.Parse(query.Get("redirect_uri"))
	values := redirect.Query()
	values.Set("code", code)
	if state := query.Get("state"); state != "" {
		values.Set("state", state)
	}
	redirect.RawQuery = values.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "oauth_unavailable", "OAuth is unavailable")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid token request")
		return
	}
	var result identity.OAuthTokenResult
	var err error
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		result, err = s.identity.ExchangeOAuthCode(r.Context(), r.Form.Get("code"), r.Form.Get("client_id"), r.Form.Get("redirect_uri"), r.Form.Get("code_verifier"))
	case "refresh_token":
		result, err = s.identity.RefreshOAuthToken(r.Context(), r.Form.Get("refresh_token"), r.Form.Get("client_id"))
	default:
		writeAPIError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or expired")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": result.AccessToken, "refresh_token": result.RefreshToken,
		"token_type": "Bearer", "expires_in": result.ExpiresIn, "scope": result.Scope,
	})
}

func (s *Server) oauthRevoke(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "oauth_unavailable", "OAuth is unavailable")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid revocation request")
		return
	}
	if err := s.identity.RevokeOAuthToken(r.Context(), r.Form.Get("token")); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "revocation_failed", "token revocation failed")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func isLoopbackOAuthHost(host string) bool {
	address := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || address != nil && address.IsLoopback()
}

func (s *Server) ready(w http.ResponseWriter, _ *http.Request) {
	ready, reason := true, ""
	if s.readiness != nil {
		ready, reason = s.readiness()
	}
	if ready {
		writeJSON(w, http.StatusOK, map[string]any{"ready": true})
		return
	}
	if reason == "" {
		reason = "not_ready"
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ready": false, "reason": reason})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.read") {
		return
	}
	servers, err := s.store.ListServers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	counts := map[string]int{"total": len(servers), "online": 0, "offline": 0, "unknown": 0}
	for _, server := range servers {
		switch server.LastStatus {
		case "online":
			counts["online"]++
		case "offline":
			counts["offline"]++
		default:
			counts["unknown"]++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service": "InfraForge", "version": s.version,
		"uptimeSeconds": int64(time.Since(s.startedAt).Seconds()),
		"mcpEndpoint":   "/mcp", "authEnabled": s.adminToken != "" && s.mcpToken != "",
		"adminAuthEnabled": s.adminToken != "", "mcpAuthEnabled": s.mcpToken != "",
		"servers": counts,
	})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "audit.read") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	values, err := controls.Metrics(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "metrics_failed", "could not collect metrics")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	for name, value := range values {
		fmt.Fprintf(w, "# TYPE infraforge_%s gauge\ninfraforge_%s %d\n", name, name, value)
	}
}

func (s *Server) listServers(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.read") {
		return
	}
	servers, err := s.store.ListServers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": servers})
}

func (s *Server) getServer(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.read") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	server, err := s.store.GetServer(r.Context(), id)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"server": server})
}

func (s *Server) createServer(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.manage") {
		return
	}
	var input domain.ServerInput
	if !decodeJSON(w, r, &input) {
		return
	}
	server, err := s.store.CreateServer(r.Context(), input)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	s.store.AddAudit(r.Context(), &server.ID, "server_create", "success", "created server "+server.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"server": server})
}

func (s *Server) updateServer(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var input domain.ServerInput
	if !decodeJSON(w, r, &input) {
		return
	}
	revision, err := parseIfMatch(r.Header.Get("If-Match"))
	if err != nil {
		writeAPIError(w, http.StatusPreconditionRequired, "revision_required", "a valid If-Match revision is required")
		return
	}
	input.Revision = revision
	server, err := s.store.UpdateServer(r.Context(), id, input)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, err)
		} else if errors.Is(err, store.ErrConflict) {
			writeAPIError(w, http.StatusPreconditionFailed, "revision_conflict", err.Error())
		} else {
			writeError(w, http.StatusBadRequest, err)
		}
		return
	}
	s.store.AddAudit(r.Context(), &server.ID, "server_update", "success", "updated server "+server.Name)
	writeJSON(w, http.StatusOK, map[string]any{"server": server})
}

func (s *Server) deleteServer(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	server, err := s.store.GetServer(r.Context(), id)
	if err != nil {
		s.storeError(w, err)
		return
	}
	var input struct {
		Name string `json:"name"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.Name != server.Name {
		writeAPIError(w, http.StatusBadRequest, "confirmation_mismatch", "type the exact server name to confirm deletion")
		return
	}
	if err := s.store.DeleteServer(r.Context(), id); err != nil {
		s.storeError(w, err)
		return
	}
	s.store.AddAudit(r.Context(), nil, "server_delete", "success", "deleted server "+server.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) archiveServer(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	revision, err := parseIfMatch(r.Header.Get("If-Match"))
	if err != nil {
		writeAPIError(w, http.StatusPreconditionRequired, "revision_required", "a valid If-Match revision is required")
		return
	}
	archiver, ok := s.store.(interface {
		ArchiveServer(context.Context, int64, int64) error
	})
	if !ok {
		writeAPIError(w, http.StatusNotImplemented, "archive_unavailable", "server archiving is unavailable")
		return
	}
	if err := archiver.ArchiveServer(r.Context(), id, revision); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeAPIError(w, http.StatusPreconditionFailed, "revision_conflict", err.Error())
		} else {
			s.storeError(w, err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) checkServer(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "operations.read") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	server, err := s.store.GetServerSecret(r.Context(), id)
	if err != nil {
		s.storeError(w, err)
		return
	}
	if s.policy == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "policy_unavailable", "policy service is unavailable")
		return
	}
	actor, _ := identity.ActorFromContext(r.Context())
	decision, err := s.policy.Authorize(r.Context(), actor, controlpolicy.Operation{
		Name: "server_check", ServerID: server.ID, ServerName: server.Name,
		Host: server.Host, Risk: "read",
	}, 0)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, "policy_denied", err.Error())
		return
	}
	resolved, err := controlpolicy.ResolveAllowedTarget(r.Context(), server.Host, decision.TargetCIDRs)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, "target_denied", err.Error())
		return
	}
	event := auditForRequest(r, &id, "server_check", "started", "health check started")
	event.PolicyDecision, event.PayloadDigest = decision.PolicyName, decision.Digest
	if err := s.audit(r.Context(), event); err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "audit_unavailable", "operation was not started because audit recording failed")
		return
	}
	server.Host = resolved.String()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	result := s.ssh.CheckWithHostKeyApproval(ctx, server, r.URL.Query().Get("approveHostKey") == "true")
	_ = s.store.SaveCheck(r.Context(), id, result)
	status := "success"
	if !result.OK {
		status = "error"
	}
	s.store.AddAudit(r.Context(), &id, "server_check", status, summary(result.Error, "health check completed"))
	code := http.StatusOK
	if !result.OK {
		code = http.StatusBadGateway
	}
	writeJSON(w, code, map[string]any{"check": result})
}

type controlStore interface {
	ListUsers(context.Context) ([]domain.User, error)
	CreateUser(context.Context, string, string, string, string, bool) (domain.User, error)
	ListUsersPage(context.Context, int64, int) ([]domain.User, bool, error)
	UpdateUser(context.Context, int64, int64, string, bool, []string, string) (domain.User, error)
	ListPermissions(context.Context) ([]string, error)
	ListRolesPage(context.Context, int64, int) ([]domain.Role, bool, error)
	CreateRole(context.Context, string, string, []string) (domain.Role, error)
	UpdateRole(context.Context, int64, string, string, []string) (domain.Role, error)
	DeleteRole(context.Context, int64) error
	ListServerGroupsPage(context.Context, int64, int) ([]domain.ServerGroup, bool, error)
	CreateServerGroup(context.Context, string, string, []int64) (domain.ServerGroup, error)
	UpdateServerGroup(context.Context, int64, int64, string, string, []int64) (domain.ServerGroup, error)
	DeleteServerGroup(context.Context, int64) error
	ListCredentialProfiles(context.Context, int64, int) ([]domain.CredentialProfile, bool, error)
	CreateCredentialProfile(context.Context, string, string, string, string, string) (domain.CredentialProfile, error)
	CreateCredentialProfileWithSource(context.Context, string, string, string, string, string, string, string, string) (domain.CredentialProfile, error)
	DeleteCredentialProfile(context.Context, int64) error
	AssignCredentialProfile(context.Context, int64, int64) error
	ListOAuthClients(context.Context, int64, int) ([]domain.OAuthClient, bool, error)
	RevokeOAuthClient(context.Context, string) error
	ListPolicies(context.Context) ([]domain.Policy, error)
	ListPoliciesPage(context.Context, int64, int) ([]domain.Policy, bool, error)
	CreatePolicy(context.Context, domain.Policy) (domain.Policy, error)
	UpdatePolicy(context.Context, int64, int64, domain.Policy) (domain.Policy, error)
	DeletePolicy(context.Context, int64) error
	ListApprovals(context.Context, string, int) ([]domain.Approval, error)
	ListApprovalsPage(context.Context, string, int64, int) ([]domain.Approval, bool, error)
	GetApproval(context.Context, int64) (domain.Approval, error)
	DecideApproval(context.Context, int64, domain.Actor, string, string) (domain.Approval, error)
	ListMonitors(context.Context, int) ([]domain.Monitor, error)
	ListMonitorsPage(context.Context, int64, int) ([]domain.Monitor, bool, error)
	GetMonitor(context.Context, int64) (domain.Monitor, error)
	CreateMonitor(context.Context, domain.Monitor) (domain.Monitor, error)
	UpdateMonitor(context.Context, int64, int64, domain.Monitor) (domain.Monitor, error)
	DeleteMonitor(context.Context, int64) error
	MonitoringHistory(context.Context, int64, int64, int) ([]domain.MonitoringPoint, error)
	ListMetricSamples(context.Context, int64, int64, int) ([]domain.MetricSample, error)
	MetricSamplesBetween(context.Context, int64, time.Time, time.Time, int) ([]domain.MetricSample, error)
	ListJobs(context.Context, int) ([]domain.Job, error)
	GetJob(context.Context, int64) (domain.Job, error)
	ListJobsPage(context.Context, int64, int) ([]domain.Job, bool, error)
	SubmitJob(context.Context, domain.Actor, string, string, int64, domain.JobSpec, string) (domain.Job, domain.JobRun, error)
	SubmitJobPlan(context.Context, domain.Actor, domain.JobPlan, string) (domain.Job, []domain.JobRun, error)
	CreateJobVersion(context.Context, int64, int64, domain.JobSpec, domain.JobVersionControls, int64, string) (domain.Job, error)
	ListJobRuns(context.Context, int64, int64, int) ([]domain.JobRun, bool, error)
	GetServerGroup(context.Context, int64) (domain.ServerGroup, error)
	ConfigureJobSchedule(context.Context, int64, string, string, string) (domain.Job, error)
	GetJobRun(context.Context, int64, bool) (domain.JobRun, error)
	JobRunOutput(context.Context, int64) (string, string, error)
	CancelJobRun(context.Context, int64) error
	ListServiceTokens(context.Context, int) ([]domain.ServiceToken, error)
	ListServiceTokensPage(context.Context, int64, int) ([]domain.ServiceToken, bool, error)
	CreateServiceToken(context.Context, string, string, *int64, []string, []int64, []string, int, time.Time, bool) (domain.ServiceToken, error)
	RevokeServiceToken(context.Context, int64) error
	RotateServiceToken(context.Context, int64, string) (domain.ServiceToken, error)
	Metrics(context.Context) (map[string]int64, error)
	ListAlerts(context.Context, int) ([]domain.Alert, error)
	ListAlertsPage(context.Context, int64, int) ([]domain.Alert, bool, error)
	CreateAlertRule(context.Context, store.AlertRule) (store.AlertRule, error)
	ListAlertRules(context.Context, int) ([]store.AlertRule, error)
	ListAlertRulesPage(context.Context, int64, int) ([]store.AlertRule, bool, error)
	UpdateAlertRule(context.Context, int64, store.AlertRule) (store.AlertRule, error)
	DeleteAlertRule(context.Context, int64) error
	CreateWebhook(context.Context, string, string, string) (domain.Webhook, error)
	CreateAlertDestination(context.Context, string, string, string, string) (domain.Webhook, error)
	UpdateAlertDestination(context.Context, int64, int64, string, string, string, string, bool) (domain.Webhook, error)
	ListWebhooks(context.Context, int) ([]domain.Webhook, error)
	ListWebhooksPage(context.Context, int64, int) ([]domain.Webhook, bool, error)
	DeleteWebhook(context.Context, int64) error
	ListAuditPage(context.Context, int64, int) ([]domain.AuditEvent, bool, error)
}

func (s *Server) controls(w http.ResponseWriter) (controlStore, bool) {
	controls, ok := s.store.(controlStore)
	if !ok {
		writeAPIError(w, http.StatusNotImplemented, "feature_unavailable", "control-plane feature is unavailable")
	}
	return controls, ok
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	users, more, err := controls.ListUsersPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "users_read_failed", "could not read users")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("users", users, more))
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	var input struct {
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
		Password    string `json:"password"`
		Role        string `json:"role"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	hash, err := identity.HashPassword(input.Password)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_password", err.Error())
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	user, err := controls.CreateUser(r.Context(), input.Username, input.DisplayName, hash, input.Role, false)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "user_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": user})
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListServiceTokensPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "tokens_read_failed", "could not read service tokens")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("tokens", items, more))
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	var input struct {
		Name           string   `json:"name"`
		Permissions    []string `json:"permissions"`
		ServerIDs      []int64  `json:"serverIds"`
		SourceCIDRs    []string `json:"sourceCidrs"`
		MaxConcurrency int      `json:"maxConcurrency"`
		ExpiresInDays  int      `json:"expiresInDays"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.ExpiresInDays < 1 || input.ExpiresInDays > 365 {
		writeAPIError(w, http.StatusBadRequest, "invalid_expiry", "token expiry must be between 1 and 365 days")
		return
	}
	for _, item := range input.SourceCIDRs {
		if _, err := netip.ParsePrefix(item); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_source_cidr", "source CIDRs must be valid network prefixes")
			return
		}
	}
	raw, err := identity.NewServiceToken()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "token_create_failed", "could not create token")
		return
	}
	actor, _ := identity.ActorFromContext(r.Context())
	var userID *int64
	if actor.Type == "user" {
		userID = &actor.ID
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.CreateServiceToken(r.Context(), input.Name, raw, userID,
		input.Permissions, input.ServerIDs, input.SourceCIDRs, input.MaxConcurrency,
		time.Now().UTC().Add(time.Duration(input.ExpiresInDays)*24*time.Hour), false)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "token_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": item, "secret": raw})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	if err := controls.RevokeServiceToken(r.Context(), id); err != nil {
		s.storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "policies.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListPoliciesPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "policies_read_failed", "could not read policies")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("policies", items, more))
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "policies.manage") {
		return
	}
	var input domain.Policy
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.CreatePolicy(r.Context(), input)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "policy_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"policy": item})
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	if !requireAnyPermission(w, r, "operations.write", "operations.approve") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, more, err := controls.ListApprovalsPage(r.Context(), r.URL.Query().Get("status"), adminCursor(r), limit)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "approvals_read_failed", "could not read approvals")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("approvals", items, more))
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "operations.approve") {
		return
	}
	actor, _ := identity.ActorFromContext(r.Context())
	var input struct {
		Decision string `json:"decision"`
		Comment  string `json:"comment"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.DecideApproval(r.Context(), id, actor, input.Decision, input.Comment)
	if err != nil {
		writeAPIError(w, http.StatusConflict, "approval_decision_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approval": item})
}

func (s *Server) requestApproval(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "operations.write") {
		return
	}
	var input struct {
		ServerID       int64    `json:"serverId"`
		Operation      string   `json:"operation"`
		Executable     string   `json:"executable"`
		Arguments      []string `json:"arguments"`
		Path           string   `json:"path"`
		Risk           string   `json:"risk"`
		Reason         string   `json:"reason"`
		MaxRuns        int      `json:"maxRuns"`
		ExpiresInHours int      `json:"expiresInHours"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.Operation == "" {
		input.Operation = "server_run"
	}
	if input.Risk == "" {
		input.Risk = "change"
	}
	if input.ExpiresInHours < 1 || input.ExpiresInHours > 24*30 {
		input.ExpiresInHours = 24
	}
	server, err := s.store.GetServer(r.Context(), input.ServerID)
	if err != nil {
		s.storeError(w, err)
		return
	}
	actor, _ := identity.ActorFromContext(r.Context())
	approval, err := s.policy.RequestApproval(r.Context(), actor, controlpolicy.Operation{
		Name: input.Operation, ServerID: server.ID, ServerName: server.Name, Host: server.Host,
		Executable: input.Executable, Arguments: input.Arguments, Path: input.Path,
		Risk: input.Risk, Reason: input.Reason,
	}, input.Reason, input.MaxRuns, time.Now().UTC().Add(time.Duration(input.ExpiresInHours)*time.Hour))
	if err != nil {
		writeAPIError(w, http.StatusForbidden, "approval_request_denied", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"approval": approval})
}

func (s *Server) listMonitors(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListMonitorsPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "monitors_read_failed", "could not read monitors")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("monitors", items, more))
}

func (s *Server) getMonitor(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.GetMonitor(r.Context(), id)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"monitor": item})
}

func (s *Server) createMonitor(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
		return
	}
	var input domain.Monitor
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.TargetType == "" {
		input.TargetType = "server"
	}
	if input.TargetType != "server" {
		writeAPIError(w, http.StatusBadRequest, "unsupported_target", "server-group monitor expansion is not enabled yet")
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.CreateMonitor(r.Context(), input)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "monitor_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"monitor": item})
}

func (s *Server) monitorHistory(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	serverID, ok := parseID(w, r)
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("cursor"), 10, 64)
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, err := controls.ListMetricSamples(r.Context(), serverID, after, queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "history_read_failed", "could not read monitoring history")
		return
	}
	var next int64
	if len(items) > 0 {
		next = items[len(items)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"history": items, "nextCursor": next})
}

func (s *Server) serverMetrics(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	serverID, ok := parseID(w, r)
	if !ok {
		return
	}
	query, err := parseMetricHistoryQuery(r.URL.Query(), time.Now().UTC())
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_metrics_range", err.Error())
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	samples, err := controls.MetricSamplesBetween(r.Context(), serverID, query.from, query.to, 50001)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "metrics_read_failed", "could not read metric history")
		return
	}
	if len(samples) > 50000 {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "metrics_history_too_dense", "metric history is too dense for this range")
		return
	}
	points := metricengine.AggregateHistory(samples, query.from, query.to, query.bucket, query.maxPoints)
	writeJSON(w, http.StatusOK, domain.MetricHistory{
		ServerID: serverID, Range: query.label, From: query.from, To: query.to,
		BucketSeconds: int64(query.bucket / time.Second), Points: points, RawSampleCount: len(samples),
		Units: map[string]string{
			"cpuPercent": "percent", "memoryUsedBytes": "bytes", "memoryTotalBytes": "bytes",
			"diskUsagePercent": "percent", "load1": "load", "load5": "load", "load15": "load",
			"failedServices": "count", "latencyMs": "milliseconds",
			"networkRxBytesPerSecond": "bytes/second", "networkTxBytesPerSecond": "bytes/second",
		},
		Aggregation: map[string]string{
			"cpuPercent": "average; minimum and maximum included", "memoryUsedBytes": "average",
			"memoryTotalBytes": "latest", "diskUsagePercent": "average; minimum and maximum included",
			"load": "average", "failedServices": "latest", "latencyMs": "average; minimum and maximum included",
			"networkThroughput": "average rate from consecutive cumulative counters; resets are missing",
		},
	})
}

type metricHistoryQuery struct {
	label     string
	from, to  time.Time
	bucket    time.Duration
	maxPoints int
}

func parseMetricHistoryQuery(values url.Values, now time.Time) (metricHistoryQuery, error) {
	ranges := map[string]struct {
		duration time.Duration
		points   int
	}{
		"1h": {time.Hour, 60}, "6h": {6 * time.Hour, 120}, "24h": {24 * time.Hour, 144},
		"7d": {7 * 24 * time.Hour, 168}, "30d": {30 * 24 * time.Hour, 180},
	}
	label := strings.TrimSpace(values.Get("range"))
	if label == "" {
		label = "24h"
	}
	selected, valid := ranges[label]
	if !valid {
		return metricHistoryQuery{}, errors.New("range must be 1h, 6h, 24h, 7d, or 30d")
	}
	from, to := now.Add(-selected.duration), now
	startValue, endValue := strings.TrimSpace(values.Get("start")), strings.TrimSpace(values.Get("end"))
	if (startValue == "") != (endValue == "") {
		return metricHistoryQuery{}, errors.New("start and end must be supplied together")
	}
	if startValue != "" {
		var err error
		from, err = time.Parse(time.RFC3339, startValue)
		if err != nil {
			return metricHistoryQuery{}, errors.New("start must be an RFC3339 timestamp")
		}
		to, err = time.Parse(time.RFC3339, endValue)
		if err != nil {
			return metricHistoryQuery{}, errors.New("end must be an RFC3339 timestamp")
		}
		from, to, label = from.UTC(), to.UTC(), "custom"
		if !to.After(from) || to.Sub(from) > 30*24*time.Hour {
			return metricHistoryQuery{}, errors.New("custom range must be positive and no longer than 30 days")
		}
		if to.After(now.Add(5 * time.Minute)) {
			return metricHistoryQuery{}, errors.New("end cannot be in the future")
		}
	}
	maxPoints := selected.points
	if value := strings.TrimSpace(values.Get("limit")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 2 || parsed > 500 {
			return metricHistoryQuery{}, errors.New("limit must be between 2 and 500")
		}
		if parsed < maxPoints || label == "custom" {
			maxPoints = parsed
		}
	}
	duration := to.Sub(from)
	bucketSeconds := int64(math.Ceil(duration.Seconds() / float64(maxPoints)))
	if bucketSeconds < 1 {
		bucketSeconds = 1
	}
	return metricHistoryQuery{label: label, from: from.UTC(), to: to.UTC(), bucket: time.Duration(bucketSeconds) * time.Second, maxPoints: maxPoints}, nil
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListJobsPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "jobs_read_failed", "could not read jobs")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("jobs", items, more))
}

func (s *Server) submitJob(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.run") {
		return
	}
	var input struct {
		Name          string                    `json:"name"`
		JobType       string                    `json:"jobType"`
		ServerID      int64                     `json:"serverId"`
		Spec          domain.JobSpec            `json:"spec"`
		ApprovalID    int64                     `json:"approvalId"`
		ScheduleKind  string                    `json:"scheduleKind"`
		ScheduleValue string                    `json:"scheduleValue"`
		Timezone      string                    `json:"timezone"`
		TargetType    string                    `json:"targetType"`
		TargetID      int64                     `json:"targetId"`
		Controls      domain.JobVersionControls `json:"controls"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	actor, _ := identity.ActorFromContext(r.Context())
	if input.TargetType == "" {
		input.TargetType = "server"
	}
	if input.TargetID == 0 {
		input.TargetID = input.ServerID
	}
	if input.TargetType == "group" {
		if input.JobType != "health_check" && (input.JobType != "command" || input.Spec.Risk != "read") {
			writeAPIError(w, http.StatusBadRequest, "unsafe_group_job", "group jobs are limited to health checks and explicitly read-only structured commands")
			return
		}
		if s.policy == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "policy_unavailable", "policy service is unavailable")
			return
		}
		controls, ok := s.controls(w)
		if !ok {
			return
		}
		group, err := controls.GetServerGroup(r.Context(), input.TargetID)
		if err != nil {
			s.storeError(w, err)
			return
		}
		operationName := "server_check"
		if input.JobType == "command" {
			operationName = "server_run"
		}
		var allowedCIDRs []string
		for _, serverID := range group.ServerIDs {
			server, err := s.store.GetServer(r.Context(), serverID)
			if err != nil {
				s.storeError(w, err)
				return
			}
			decision, err := s.policy.Authorize(r.Context(), actor, controlpolicy.Operation{Name: operationName, ServerID: server.ID, ServerName: server.Name, Host: server.Host, Executable: input.Spec.Executable, Arguments: input.Spec.Arguments, Path: input.Spec.WorkingDirectory, Risk: "read"}, 0)
			if err != nil {
				writeAPIError(w, http.StatusForbidden, "policy_denied", err.Error())
				return
			}
			for _, prefix := range decision.TargetCIDRs {
				allowedCIDRs = append(allowedCIDRs, prefix.String())
			}
		}
		input.Spec.Risk = "read"
		input.Spec.TargetCIDRs = strings.Join(allowedCIDRs, ",")
		if err := s.audit(r.Context(), auditForRequest(r, nil, "job_submit", "queued", "bounded group job queued")); err != nil {
			writeAPIError(w, http.StatusServiceUnavailable, "audit_unavailable", "job was not queued because audit recording failed")
			return
		}
		plan := domain.JobPlan{Name: input.Name, JobType: input.JobType, TargetType: "group", TargetID: input.TargetID, Spec: input.Spec, ScheduleKind: input.ScheduleKind, ScheduleValue: input.ScheduleValue, Timezone: input.Timezone, Controls: input.Controls, ApprovalID: input.ApprovalID}
		job, runs, err := controls.SubmitJobPlan(r.Context(), actor, plan, "manual")
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "job_submit_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job": job, "runs": runs, "jobId": job.ID})
		return
	}
	server, err := s.store.GetServer(r.Context(), input.TargetID)
	if err != nil {
		s.storeError(w, err)
		return
	}
	risk := input.Spec.Risk
	if input.JobType == "health_check" {
		risk = "read"
		input.Spec.Risk = risk
	}
	if risk == "" {
		risk = "change"
		input.Spec.Risk = risk
	}
	if err := store.ValidateSchedule(input.ScheduleKind, input.ScheduleValue, input.Timezone); err != nil {
		writeAPIError(w, http.StatusBadRequest, "schedule_invalid", err.Error())
		return
	}
	if s.policy == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "policy_unavailable", "policy service is unavailable")
		return
	}
	operationName := "server_run"
	if input.JobType == "health_check" {
		operationName = "server_check"
	}
	operation := controlpolicy.Operation{
		Name: operationName, ServerID: server.ID, ServerName: server.Name, Host: server.Host,
		Executable: input.Spec.Executable, Arguments: input.Spec.Arguments,
		Path: input.Spec.WorkingDirectory, Risk: risk,
	}
	var decision controlpolicy.Decision
	if input.ScheduleKind != "" && input.ScheduleKind != "manual" && risk != "read" {
		decision, err = s.policy.AuthorizeScheduled(r.Context(), actor, operation, input.ApprovalID)
	} else {
		decision, err = s.policy.Authorize(r.Context(), actor, operation, input.ApprovalID)
	}
	if err != nil {
		code := "policy_denied"
		status := http.StatusForbidden
		if errors.Is(err, controlpolicy.ErrApprovalRequired) {
			code, status = "approval_required", http.StatusConflict
		}
		writeAPIError(w, status, code, err.Error())
		return
	}
	var cidrs []string
	for _, prefix := range decision.TargetCIDRs {
		cidrs = append(cidrs, prefix.String())
	}
	input.Spec.TargetCIDRs = strings.Join(cidrs, ",")
	input.Spec.ApprovalID = input.ApprovalID
	if err := s.audit(r.Context(), auditForRequest(r, &server.ID, "job_submit", "queued", "durable job queued")); err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "audit_unavailable", "job was not queued because audit recording failed")
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	plan := domain.JobPlan{Name: input.Name, JobType: input.JobType, TargetType: "server", TargetID: input.TargetID, Spec: input.Spec, ScheduleKind: input.ScheduleKind, ScheduleValue: input.ScheduleValue, Timezone: input.Timezone, Controls: input.Controls, ApprovalID: input.ApprovalID, ApprovalDigest: decision.Digest}
	job, runs, err := controls.SubmitJobPlan(r.Context(), actor, plan, "manual")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "job_submit_failed", err.Error())
		return
	}
	var run domain.JobRun
	if len(runs) > 0 {
		run = runs[0]
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job, "run": run, "runs": runs, "jobId": job.ID, "runId": run.ID})
}

func (s *Server) getJobRun(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	run, err := controls.GetJobRun(r.Context(), id, false)
	if err != nil {
		s.storeError(w, err)
		return
	}
	payload := map[string]any{"run": run}
	if r.URL.Query().Get("output") == "1" && requirePermission(w, r, "operations.read") {
		stdout, stderr, err := controls.JobRunOutput(r.Context(), id)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "output_read_failed", "could not decrypt retained output")
			return
		}
		payload["stdout"], payload["stderr"] = stdout, stderr
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) cancelJobRun(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.run") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	if err := controls.CancelJobRun(r.Context(), id); err != nil {
		writeAPIError(w, http.StatusConflict, "job_cancel_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"cancelRequested": true})
}

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListAlertsPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "alerts_read_failed", "could not read alerts")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("alerts", items, more))
}

func (s *Server) createAlertRule(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
		return
	}
	var input store.AlertRule
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.CreateAlertRule(r.Context(), input)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "alert_rule_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"rule": item})
}

func (s *Server) createWebhook(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
		return
	}
	var input struct {
		Name   string `json:"name"`
		Type   string `json:"type"`
		URL    string `json:"url"`
		Secret string `json:"secret"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.CreateAlertDestination(r.Context(), input.Name, input.Type, input.URL, input.Secret)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "webhook_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"webhook": item})
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "audit.read") {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	events, more, err := controls.ListAuditPage(r.Context(), adminCursor(r), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("events", events, more))
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	if s.identity != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if publicRoute(r) {
				next.ServeHTTP(w, r)
				return
			}
			sourceIP := clientIP(r)
			var actor domain.Actor
			var csrfHash string
			var authenticated bool
			var releaseToken func()
			if cookie, err := r.Cookie(sessionCookieName); err == nil {
				if sessionActor, sessionCSRF, authErr := s.identity.AuthenticateSession(r.Context(), cookie.Value); authErr == nil {
					actor, csrfHash, authenticated = sessionActor, sessionCSRF, true
				}
			}
			if !authenticated {
				if raw := bearerToken(r.Header.Get("Authorization")); raw != "" {
					if tokenActor, release, authErr := s.identity.AcquireServiceToken(r.Context(), raw, sourceIP); authErr == nil {
						actor, authenticated, releaseToken = tokenActor, true, release
					} else if oauthActor, oauthErr := s.identity.AuthenticateOAuthToken(r.Context(), raw); oauthErr == nil {
						actor, authenticated = oauthActor, true
					}
				}
			}
			if !authenticated {
				challenge := `Bearer realm="InfraForge"`
				if s.externalURL != "" {
					challenge += `, resource_metadata="` + s.externalURL + `/.well-known/oauth-protected-resource"`
				}
				w.Header().Set("WWW-Authenticate", challenge)
				writeAPIError(w, http.StatusUnauthorized, "authentication_required", "authentication required")
				return
			}
			actor.SourceIP = sourceIP
			actor.RequestID = requestID(r.Context())
			if actor.Type == "user" && !actor.MFAVerified && !mfaEnrollmentRoute(r.URL.Path) {
				writeAPIError(w, http.StatusForbidden, "mfa_required", "MFA enrollment or verification is required")
				return
			}
			ctx := identity.WithActor(r.Context(), actor)
			if csrfHash != "" {
				ctx = context.WithValue(ctx, csrfContextKey{}, csrfHash)
			}
			if releaseToken != nil {
				defer releaseToken()
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	if s.adminToken == "" && s.mcpToken == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		expected := s.adminToken
		mcpRequest := r.URL.Path == "/mcp"
		if mcpRequest {
			expected = s.mcpToken
		}
		if expected == "" {
			writeError(w, http.StatusServiceUnavailable, errors.New("authentication is not configured"))
			return
		}
		provided := bearerToken(r.Header.Get("Authorization"))
		if !mcpRequest && provided == "" {
			if username, password, ok := r.BasicAuth(); ok && username == "admin" {
				provided = password
			}
		}
		if !secureEqual(provided, expected) {
			if mcpRequest {
				w.Header().Set("WWW-Authenticate", `Bearer realm="InfraForge MCP"`)
			} else {
				w.Header().Set("WWW-Authenticate", `Basic realm="InfraForge Admin", charset="UTF-8"`)
			}
			writeError(w, http.StatusUnauthorized, errors.New("authentication required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func publicRoute(r *http.Request) bool {
	if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" ||
		r.URL.Path == "/api/auth/login" || r.URL.Path == "/" ||
		r.URL.Path == "/app.js" || r.URL.Path == "/styles.css" ||
		r.URL.Path == "/favicon.ico" ||
		strings.HasPrefix(r.URL.Path, "/.well-known/") ||
		r.URL.Path == "/oauth/token" || r.URL.Path == "/oauth/register" || r.URL.Path == "/oauth/revoke" {
		return true
	}
	return false
}

func mfaEnrollmentRoute(path string) bool {
	return path == "/api/auth/me" || path == "/api/auth/logout" ||
		path == "/api/auth/mfa/begin" || path == "/api/auth/mfa/confirm"
}

func (s *Server) networkAccess(next http.Handler) http.Handler {
	if len(s.networks) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			writeError(w, http.StatusForbidden, errors.New("client network is not allowed"))
			return
		}
		address, err := netip.ParseAddr(host)
		if err != nil {
			writeError(w, http.StatusForbidden, errors.New("client network is not allowed"))
			return
		}
		address = address.Unmap()
		for _, prefix := range s.networks {
			if prefix.Contains(address) {
				next.ServeHTTP(w, r)
				return
			}
		}
		writeError(w, http.StatusForbidden, errors.New("client network is not allowed"))
	})
}

func bearerToken(header string) string {
	scheme, value, found := strings.Cut(strings.TrimSpace(header), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(value)
}

func secureEqual(provided, expected string) bool {
	providedHash := sha256.Sum256([]byte(provided))
	expectedHash := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(providedHash[:], expectedHash[:]) == 1
}

func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") &&
			(r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete) &&
			r.URL.Path != "/api/auth/login" {
			if csrfHash, ok := r.Context().Value(csrfContextKey{}).(string); ok {
				if !identity.CSRFMatches(r.Header.Get("X-CSRF-Token"), csrfHash) {
					writeAPIError(w, http.StatusForbidden, "csrf_failed", "request verification failed")
					return
				}
			} else if r.Header.Get("X-InfraForge-Request") != "1" {
				writeAPIError(w, http.StatusForbidden, "csrf_failed", "request verification failed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type requestContextKey struct{}
type csrfContextKey struct{}

func (s *Server) requestIDs(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if id == "" || len(id) > 100 {
			var raw [16]byte
			_, _ = rand.Read(raw[:])
			id = hex.EncodeToString(raw[:])
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestContextKey{}, id)))
	})
}

func requestID(ctx context.Context) string {
	value, _ := ctx.Value(requestContextKey{}).(string)
	return value
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(host)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		if s.secureCookie {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.logger.Error("HTTP handler panic", "error", recovered)
				writeError(w, http.StatusInternalServerError, errors.New("internal server error"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) storeError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeError(w, http.StatusInternalServerError, err)
}

func requirePermission(w http.ResponseWriter, r *http.Request, permission string) bool {
	actor, ok := identity.ActorFromContext(r.Context())
	if !ok {
		// Compatibility path for tests and the deprecated token-only constructor.
		return true
	}
	if !actor.Can(permission) {
		writeAPIError(w, http.StatusForbidden, "permission_denied", "permission denied")
		return false
	}
	return true
}

func requireAnyPermission(w http.ResponseWriter, r *http.Request, permissions ...string) bool {
	actor, ok := identity.ActorFromContext(r.Context())
	if !ok {
		return true
	}
	for _, permission := range permissions {
		if actor.Can(permission) {
			return true
		}
	}
	writeAPIError(w, http.StatusForbidden, "permission_denied", "permission denied")
	return false
}

func queryLimit(r *http.Request) int {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit < 1 || limit > 200 {
		return 50
	}
	return limit
}

func (s *Server) audit(ctx context.Context, event domain.AuditEvent) error {
	if writer, ok := s.store.(interface {
		WriteAudit(context.Context, domain.AuditEvent) error
	}); ok {
		return writer.WriteAudit(ctx, event)
	}
	s.store.AddAudit(ctx, event.ServerID, event.Action, event.Status, event.Summary)
	return nil
}

func auditForRequest(r *http.Request, serverID *int64, action, status, summary string) domain.AuditEvent {
	event := domain.AuditEvent{
		ServerID: serverID, Action: action, Status: status, Summary: summary,
		RequestID: requestID(r.Context()), SourceIP: clientIP(r), Outcome: status,
	}
	if actor, ok := identity.ActorFromContext(r.Context()); ok {
		event.ActorType = actor.Type
		if actor.ID != 0 {
			id := actor.ID
			event.ActorID = &id
		}
	}
	return event
}

func parseIfMatch(value string) (int64, error) {
	value = strings.TrimSpace(strings.Trim(value, `"`))
	value = strings.TrimPrefix(value, "rev-")
	revision, err := strconv.ParseInt(value, 10, 64)
	if err != nil || revision < 1 {
		return 0, errors.New("invalid revision")
	}
	return revision, nil
}

func parseID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusBadRequest, errors.New("invalid server id"))
		return 0, false
	}
	return id, true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 6<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("invalid JSON: %w", err))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"error": err.Error()})
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": message, "code": code})
}

func summary(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	if len(value) > 300 {
		return value[:300]
	}
	return value
}
