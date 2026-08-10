package webui

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/store"
)

func adminCursor(r *http.Request) int64 {
	raw := r.URL.Query().Get("cursor")
	if raw == "" {
		raw = r.URL.Query().Get("after")
	}
	value, _ := strconv.ParseInt(raw, 10, 64)
	return value
}

func pageResponse(key string, items any, more bool) map[string]any {
	var next int64
	value := reflect.ValueOf(items)
	if value.Kind() == reflect.Slice && value.Len() > 0 {
		last := value.Index(value.Len() - 1)
		if last.Kind() == reflect.Pointer {
			last = last.Elem()
		}
		if last.Kind() == reflect.Struct {
			field := last.FieldByName("ID")
			if field.IsValid() && field.CanInt() {
				next = field.Int()
			}
		}
	}
	return map[string]any{key: items, "nextCursor": next, "more": more}
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var input struct {
		Revision    int64    `json:"revision"`
		DisplayName string   `json:"displayName"`
		Enabled     bool     `json:"enabled"`
		Roles       []string `json:"roles"`
		Password    string   `json:"password"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	hash := ""
	var err error
	if input.Password != "" {
		hash, err = identity.HashPassword(input.Password)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_password", err.Error())
			return
		}
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.UpdateUser(r.Context(), id, input.Revision, input.DisplayName, input.Enabled, input.Roles, hash)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": item})
}

func (s *Server) rotateToken(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	raw, err := identity.NewServiceToken()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "token_rotation_failed", "could not generate token")
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.RotateServiceToken(r.Context(), id, raw)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": item, "secret": raw})
}

func (s *Server) listPermissions(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, err := controls.ListPermissions(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "permissions_read_failed", "could not read permissions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": items})
}

func (s *Server) listRoles(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListRolesPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "roles_read_failed", "could not read roles")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("roles", items, more))
}
func (s *Server) createRole(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	var input struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.CreateRole(r.Context(), input.Name, input.Description, input.Permissions)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "role_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"role": item})
}
func (s *Server) updateRole(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var input struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.UpdateRole(r.Context(), id, input.Name, input.Description, input.Permissions)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "role_update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"role": item})
}
func (s *Server) deleteRole(w http.ResponseWriter, r *http.Request) {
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
	if err := controls.DeleteRole(r.Context(), id); err != nil {
		writeAPIError(w, http.StatusConflict, "role_delete_failed", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listServerGroups(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "policies.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListServerGroupsPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "groups_read_failed", "could not read server groups")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("groups", items, more))
}
func (s *Server) createServerGroup(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "policies.manage") {
		return
	}
	var input struct {
		Name        string  `json:"name"`
		Description string  `json:"description"`
		ServerIDs   []int64 `json:"serverIds"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.CreateServerGroup(r.Context(), input.Name, input.Description, input.ServerIDs)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "group_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"group": item})
}
func (s *Server) updateServerGroup(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "policies.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var input struct {
		Revision    int64   `json:"revision"`
		Name        string  `json:"name"`
		Description string  `json:"description"`
		ServerIDs   []int64 `json:"serverIds"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.UpdateServerGroup(r.Context(), id, input.Revision, input.Name, input.Description, input.ServerIDs)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"group": item})
}
func (s *Server) deleteServerGroup(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "policies.manage") {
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
	if err := controls.DeleteServerGroup(r.Context(), id); err != nil {
		writeAPIError(w, http.StatusConflict, "group_delete_failed", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listCredentialProfiles(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "credentials.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListCredentialProfiles(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "profiles_read_failed", "could not read credential profiles")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("profiles", items, more))
}
func (s *Server) createCredentialProfile(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "credentials.manage") {
		return
	}
	var input struct {
		Name          string `json:"name"`
		Description   string `json:"description"`
		AuthType      string `json:"authType"`
		SourceType    string `json:"sourceType"`
		SourceRef     string `json:"sourceRef"`
		Password      string `json:"password"`
		PrivateKey    string `json:"privateKey"`
		KeyPassphrase string `json:"keyPassphrase"`
		Certificate   string `json:"certificate"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	credential := input.Password
	if input.AuthType == domain.AuthPrivateKey || input.AuthType == domain.AuthSSHCert {
		credential = input.PrivateKey
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.CreateCredentialProfileWithSource(r.Context(), input.Name, input.Description, input.AuthType, input.SourceType, input.SourceRef, credential, input.KeyPassphrase, input.Certificate)
	input.Password = ""
	input.PrivateKey = ""
	input.KeyPassphrase = ""
	input.Certificate = ""
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "profile_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"profile": item})
}
func (s *Server) deleteCredentialProfile(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "credentials.manage") {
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
	if err := controls.DeleteCredentialProfile(r.Context(), id); err != nil {
		writeAPIError(w, http.StatusConflict, "profile_delete_failed", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) assignCredentialProfile(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "credentials.manage") {
		return
	}
	serverID, ok := parseID(w, r)
	if !ok {
		return
	}
	var input struct {
		ProfileID int64 `json:"profileId"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	if err := controls.AssignCredentialProfile(r.Context(), serverID, input.ProfileID); err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assigned": true})
}

func (s *Server) listAlertRules(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListAlertRulesPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "alert_rules_read_failed", "could not read alert rules")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("rules", items, more))
}
func (s *Server) updateAlertRule(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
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
	item, err := controls.UpdateAlertRule(r.Context(), id, input)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": item})
}
func (s *Server) deleteAlertRule(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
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
	if err := controls.DeleteAlertRule(r.Context(), id); err != nil {
		s.storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) listWebhooks(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListWebhooksPage(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "webhooks_read_failed", "could not read webhooks")
		return
	}
	writeJSON(w, http.StatusOK, pageResponse("webhooks", items, more))
}
func (s *Server) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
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
	if err := controls.DeleteWebhook(r.Context(), id); err != nil {
		s.storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) updateWebhook(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var input struct {
		Revision int64  `json:"revision"`
		Name     string `json:"name"`
		Type     string `json:"type"`
		URL      string `json:"url"`
		Secret   string `json:"secret"`
		Enabled  bool   `json:"enabled"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.UpdateAlertDestination(r.Context(), id, input.Revision, input.Name, input.Type, input.URL, input.Secret, input.Enabled)
	input.Secret = ""
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhook": item})
}

func (s *Server) createJobVersion(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
		return
	}
	jobID, ok := parseID(w, r)
	if !ok {
		return
	}
	expected, err := parseIfMatch(r.Header.Get("If-Match"))
	if err != nil {
		writeAPIError(w, http.StatusPreconditionRequired, "if_match_required", "a current If-Match job revision is required")
		return
	}
	var input struct {
		Spec       domain.JobSpec            `json:"spec"`
		Controls   domain.JobVersionControls `json:"controls"`
		ApprovalID int64                     `json:"approvalId"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	current, err := controls.GetJob(r.Context(), jobID)
	if err != nil {
		s.storeError(w, err)
		return
	}
	approvalDigest := ""
	if current.ScheduleKind != "manual" && input.Spec.Risk != "read" {
		if current.TargetType != "server" || s.policy == nil {
			writeAPIError(w, http.StatusForbidden, "policy_denied", "scheduled mutation requires policy validation")
			return
		}
		server, err := s.store.GetServer(r.Context(), current.TargetID)
		if err != nil {
			s.storeError(w, err)
			return
		}
		actor, _ := identity.ActorFromContext(r.Context())
		decision, err := s.policy.AuthorizeScheduled(r.Context(), actor, controlpolicy.Operation{Name: "server_run", ServerID: server.ID, ServerName: server.Name, Host: server.Host, Executable: input.Spec.Executable, Arguments: input.Spec.Arguments, Path: input.Spec.WorkingDirectory, Risk: input.Spec.Risk}, input.ApprovalID)
		if err != nil {
			writeAPIError(w, http.StatusForbidden, "approval_invalid", err.Error())
			return
		}
		approvalDigest = decision.Digest
	}
	job, err := controls.CreateJobVersion(r.Context(), jobID, expected, input.Spec, input.Controls, input.ApprovalID, approvalDigest)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeAPIError(w, http.StatusPreconditionFailed, "revision_conflict", "job changed; reload before creating a version")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "job_version_failed", err.Error())
		return
	}
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, job.Revision))
	writeJSON(w, http.StatusCreated, map[string]any{"job": job})
}

func (s *Server) listJobRuns(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.read") {
		return
	}
	jobID, ok := parseID(w, r)
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("cursor"), 10, 64)
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListJobRuns(r.Context(), jobID, after, queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "job_runs_read_failed", "could not read job runs")
		return
	}
	var next int64
	if len(items) > 0 {
		next = items[len(items)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": items, "nextCursor": next, "more": more})
}

func (s *Server) listOAuthClients(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	items, more, err := controls.ListOAuthClients(r.Context(), adminCursor(r), queryLimit(r))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "oauth_clients_read_failed", "could not read OAuth clients")
		return
	}
	var next int64
	if len(items) > 0 {
		next = items[len(items)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": items, "nextCursor": next, "more": more})
}

func (s *Server) revokeOAuthClient(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "users.manage") {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("id"))
	if clientID == "" || len(clientID) > 128 {
		writeAPIError(w, http.StatusBadRequest, "invalid_client_id", "a valid client ID is required")
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	if err := controls.RevokeOAuthClient(r.Context(), clientID); err != nil {
		s.storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "policies.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var input struct {
		Revision int64         `json:"revision"`
		Policy   domain.Policy `json:"policy"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.UpdatePolicy(r.Context(), id, input.Revision, input.Policy)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": item})
}
func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "policies.manage") {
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
	if err := controls.DeletePolicy(r.Context(), id); err != nil {
		s.storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) updateMonitor(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var input struct {
		Revision int64          `json:"revision"`
		Monitor  domain.Monitor `json:"monitor"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	controls, ok := s.controls(w)
	if !ok {
		return
	}
	item, err := controls.UpdateMonitor(r.Context(), id, input.Revision, input.Monitor)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"monitor": item})
}
func (s *Server) deleteMonitor(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "jobs.manage") {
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
	if err := controls.DeleteMonitor(r.Context(), id); err != nil {
		s.storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
