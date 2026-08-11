package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/actions"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	"github.com/infraforge/infraforge/internal/store"
)

// requestServerAction handles POST /api/servers/{id}/actions/request
func (s *Server) requestServerAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.request") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.request required"})
		return
	}

	serverIDStr := r.PathValue("id")
	serverID, err := strconv.ParseInt(serverIDStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server id"})
		return
	}

	var payload struct {
		ActionType  string                     `json:"action_type"`
		ServiceName string                     `json:"service_name"`
		Reason      string                     `json:"reason"`
		Evidence    []domain.EvidenceReference `json:"evidence"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON payload"})
		return
	}

	if payload.ActionType != string(domain.ActionRestartService) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "only restart_service is supported initially"})
		return
	}

	if err := actions.ValidateServiceName(payload.ServiceName); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	if payload.Reason == "" {
		payload.Reason = "requested via API"
	}
	if len(payload.Evidence) == 0 {
		payload.Evidence = []domain.EvidenceReference{{Kind: "api_request", Reference: actor.Username}}
	}

	req := domain.ActionRequest{
		RequestID: "req-" + strconv.FormatInt(serverID, 10) + "-" + strconv.FormatInt(time.Now().UnixNano(), 10),
		Target:    domain.ActionTarget{ServerID: serverID, ResourceType: "service", Resource: payload.ServiceName + ".service"},
		Type:      domain.ActionRestartService,
		Parameters: []domain.ActionParameter{
			{Name: "service_name", Type: domain.ActionParameterString, Value: payload.ServiceName},
		},
		Reason:         payload.Reason,
		Evidence:       payload.Evidence,
		Confidence:     1.0,
		Risk:           domain.ActionRiskModerate,
		Scope:          domain.ActionScope{ServerIDs: []int64{serverID}, Resources: []string{payload.ServiceName + ".service"}},
		ExpectedResult: "active",
		RequestedAt:    time.Now().UTC(),
	}

	if s.actionEngine != nil {
		execRes, verifRes, err := s.actionEngine.SubmitAndExecute(ctx, req, actor.Username, "", "")
		if err != nil {
			if errors.Is(err, actions.ErrSeparationOfDuties) || errors.Is(err, actions.ErrPolicyDenied) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "execution": execRes, "verification": verifRes})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "request": req, "execution": execRes, "verification": verifRes})
		return
	}

	// Fallback save in store
	if err := s.store.CreateActionRequest(ctx, req, actor.Username, "submitted"); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "request_id": req.RequestID, "status": "submitted"})
}

// listServerActions handles GET /api/servers/{id}/actions
func (s *Server) listServerActions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	serverIDStr := r.PathValue("id")
	serverID, err := strconv.ParseInt(serverIDStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server id"})
		return
	}

	items, err := s.store.ListActionRequests(ctx, serverID, 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"actions": items})
}

// getAction handles GET /api/actions/{id}
func (s *Server) getAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	requestID := r.PathValue("id")
	req, requester, status, err := s.store.GetActionRequest(ctx, requestID)
	if err != nil {
		if errors.Is(err, store.ErrActionNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "action request not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"request":   req,
		"requester": requester,
		"status":    status,
	})
}

// setServerAutonomy handles POST /api/servers/{id}/autonomy
func (s *Server) setServerAutonomy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") && !actor.Can("users.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator or actions.approve permission required"})
		return
	}

	serverIDStr := r.PathValue("id")
	serverID, err := strconv.ParseInt(serverIDStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server id"})
		return
	}

	var payload struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON payload"})
		return
	}

	if err := s.store.SetServerAutonomousRemediation(ctx, serverID, payload.Enabled); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "server_id": serverID, "autonomous_remediation_enabled": payload.Enabled})
}

// approveAction handles POST /api/actions/{id}/approve
func (s *Server) approveAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.approve required"})
		return
	}

	requestID := r.PathValue("id")
	req, requester, status, err := s.store.GetActionRequest(ctx, requestID)
	if err != nil {
		if errors.Is(err, store.ErrActionNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "action request not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	if status != "submitted" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "action is not in submitted state"})
		return
	}

	// Enforcement of Separation of Duties: Requester cannot approve own action request
	if strings.EqualFold(strings.TrimSpace(requester), strings.TrimSpace(actor.Username)) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": actions.ErrSeparationOfDuties.Error()})
		return
	}

	var payload struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&payload)
	if payload.Reason == "" {
		payload.Reason = "approved via REST API"
	}

	now := time.Now().UTC()
	intentDigest, _ := domain.ActionRequestDigest(req)
	decision := domain.AuthorizationDecision{
		DecisionID:   "dec-" + requestID,
		Approved:     true,
		Reason:       payload.Reason,
		Authority:    actor.Username,
		Mode:         domain.ActionPolicyHumanApproval,
		IntentDigest: intentDigest,
		PolicyDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		Replay:       domain.AuthorizationOneTime,
		DecidedAt:    now,
		ExpiresAt:    now.Add(time.Hour),
	}

	if err := s.store.SaveActionApproval(ctx, decision, requestID, "policy-default"); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_ = s.store.UpdateActionRequestStatus(ctx, requestID, "authorized")

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "request_id": requestID, "status": "authorized"})
}

// executeAction handles POST /api/actions/{id}/execute
func (s *Server) executeAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.execute") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.execute required"})
		return
	}

	requestID := r.PathValue("id")
	req, requester, status, err := s.store.GetActionRequest(ctx, requestID)
	if err != nil {
		if errors.Is(err, store.ErrActionNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "action request not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	if status != "authorized" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "action is not in authorized state; human approval is required before execution"})
		return
	}

	if s.actionEngine == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "action engine not configured"})
		return
	}

	execRes, verifRes, err := s.actionEngine.SubmitAndExecute(ctx, req, requester, actor.Username, "executed via REST API")
	if err != nil {
		if errors.Is(err, actions.ErrSeparationOfDuties) || errors.Is(err, actions.ErrPolicyDenied) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "execution": execRes, "verification": verifRes})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "request_id": requestID, "execution": execRes, "verification": verifRes})
}

// listCatalog handles GET /api/actions/catalog
func (s *Server) listCatalog(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	cat := actions.DefaultCatalog()
	writeJSON(w, http.StatusOK, map[string]any{"catalog": cat.List()})
}

// previewAction handles POST /api/actions/preview
func (s *Server) previewAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	var req domain.ActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON request payload"})
		return
	}

	previewEngine := actions.NewPreviewEngine(actions.DefaultCatalog(), nil, s.store)
	preview, err := previewEngine.GeneratePreview(ctx, req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"preview": preview})
}

// rejectAction handles POST /api/actions/{id}/reject
func (s *Server) rejectAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.approve required"})
		return
	}

	requestID := r.PathValue("id")
	var payload struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&payload)
	if payload.Reason == "" {
		payload.Reason = "rejected by operator"
	}

	if err := s.store.RejectActionRequest(ctx, requestID, actor.Username, payload.Reason); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "request_id": requestID, "status": "rejected"})
}

// listIncidents handles GET /api/incidents
func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	serverIDStr := r.URL.Query().Get("server_id")
	var serverID int64
	if serverIDStr != "" {
		serverID, _ = strconv.ParseInt(serverIDStr, 10, 64)
	}

	items, err := s.store.ListIncidents(ctx, serverID, 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": items})
}

// getIncident handles GET /api/incidents/{id}
func (s *Server) getIncident(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	incidentID := r.PathValue("id")
	inc, err := s.store.GetIncident(ctx, incidentID)
	if err != nil {
		if errors.Is(err, domain.ErrIncidentNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "incident not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"incident": inc})
}

// getIncidentTimeline handles GET /api/incidents/{id}/timeline
func (s *Server) getIncidentTimeline(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	incidentID := r.PathValue("id")
	events, err := s.store.GetIncidentTimeline(ctx, incidentID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"timeline": events})
}

// getServerAutonomyMode handles GET /api/servers/{id}/autonomy-mode
func (s *Server) getServerAutonomyMode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	serverIDStr := r.PathValue("id")
	serverID, err := strconv.ParseInt(serverIDStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server id"})
		return
	}

	mode, err := s.store.GetServerAutonomyMode(ctx, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"server_id": serverID, "autonomy_mode": mode})
}

// setServerAutonomyMode handles PUT /api/servers/{id}/autonomy-mode
func (s *Server) setServerAutonomyMode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") && !actor.Can("users.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator or actions.approve permission required"})
		return
	}

	serverIDStr := r.PathValue("id")
	serverID, err := strconv.ParseInt(serverIDStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server id"})
		return
	}

	var payload struct {
		AutonomyMode string `json:"autonomy_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON payload"})
		return
	}

	mode := domain.AutonomyMode(payload.AutonomyMode)
	if !mode.IsValid() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "autonomy_mode must be off, shadow, or active"})
		return
	}

	if err := s.store.SetServerAutonomyMode(ctx, serverID, mode); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "server_id": serverID, "autonomy_mode": mode})
}

// resetServerAutonomySuspension handles POST /api/servers/{id}/autonomy-reset
func (s *Server) resetServerAutonomySuspension(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") && !actor.Can("users.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator or actions.approve permission required"})
		return
	}

	serverIDStr := r.PathValue("id")
	serverID, err := strconv.ParseInt(serverIDStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server id"})
		return
	}

	if err := s.store.ResetServerAutonomySuspension(ctx, serverID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "server_id": serverID, "status": "suspension_reset"})
}

// listMaintenanceWindows handles GET /api/maintenance-windows
func (s *Server) listMaintenanceWindows(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	serverIDStr := r.URL.Query().Get("server_id")
	var serverID int64
	if serverIDStr != "" {
		serverID, _ = strconv.ParseInt(serverIDStr, 10, 64)
	}

	windows, err := s.store.ListMaintenanceWindows(ctx, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"maintenance_windows": windows})
}

// createMaintenanceWindow handles POST /api/maintenance-windows
func (s *Server) createMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") && !actor.Can("users.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator or actions.approve permission required"})
		return
	}

	var win domain.MaintenanceWindow
	if err := json.NewDecoder(r.Body).Decode(&win); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON payload"})
		return
	}

	if win.WindowID == "" {
		win.WindowID = fmt.Sprintf("mw-%d-%d", win.ServerID, time.Now().UTC().UnixNano())
	}
	if win.Timezone == "" {
		win.Timezone = "UTC"
	}
	win.Enabled = true

	if err := s.store.CreateMaintenanceWindow(ctx, win); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "maintenance_window": win})
}

// deleteMaintenanceWindow handles DELETE /api/maintenance-windows/{id}
func (s *Server) deleteMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") && !actor.Can("users.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator or actions.approve permission required"})
		return
	}

	windowID := r.PathValue("id")
	if err := s.store.DeleteMaintenanceWindow(ctx, windowID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "window_id": windowID})
}

// listTriggerRules handles GET /api/trigger-rules
func (s *Server) listTriggerRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "permission actions.read required"})
		return
	}

	rules, err := s.store.ListTriggerRules(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"trigger_rules": rules})
}

// createTriggerRule handles POST /api/trigger-rules
func (s *Server) createTriggerRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") && !actor.Can("users.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator or actions.approve permission required"})
		return
	}

	var rule domain.TriggerRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON payload"})
		return
	}

	if rule.RuleID == "" {
		rule.RuleID = fmt.Sprintf("trig-%d", time.Now().UTC().UnixNano())
	}
	rule.Enabled = true

	if err := s.store.CreateTriggerRule(ctx, rule); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "trigger_rule": rule})
}

// deleteTriggerRule handles DELETE /api/trigger-rules/{id}
func (s *Server) deleteTriggerRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor, ok := identity.ActorFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	if !actor.Can("actions.approve") && !actor.Can("users.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator or actions.approve permission required"})
		return
	}

	ruleID := r.PathValue("id")
	if err := s.store.DeleteTriggerRule(ctx, ruleID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule_id": ruleID})
}
