package webui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	"github.com/infraforge/infraforge/internal/reasoningapp"
)

func (s *Server) reasoningHistory(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.authorizeReasoningServer(w, r, "reasoning.read")
	if !ok {
		return
	}
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > 100 {
		writeAPIError(w, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 100")
		return
	}
	if s.reasoning == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "reasoning_unavailable", "reasoning service is unavailable")
		return
	}
	items, err := s.reasoning.History(r.Context(), id, before, limit)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "reasoning_history_failed", "reasoning history is unavailable")
		return
	}
	next := int64(0)
	if len(items) > 0 {
		next = items[len(items)-1].Run.ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": items, "next": next})
}

func (s *Server) getReasoningRun(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.authorizeReasoningServer(w, r, "reasoning.read")
	if !ok {
		return
	}
	if s.reasoning == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "reasoning_unavailable", "reasoning service is unavailable")
		return
	}
	runID, err := strconv.ParseInt(r.PathValue("runID"), 10, 64)
	if err != nil || runID < 1 {
		writeAPIError(w, http.StatusBadRequest, "invalid_run_id", "reasoning run ID is invalid")
		return
	}
	result, err := s.reasoning.Get(r.Context(), id, runID)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "reasoning_run_not_found", "reasoning run was not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

func (s *Server) runReasoning(w http.ResponseWriter, r *http.Request) {
	id, actor, ok := s.authorizeReasoningServer(w, r, "reasoning.run")
	if !ok {
		return
	}
	if s.reasoning == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "reasoning_unavailable", "reasoning service is unavailable")
		return
	}
	var input struct {
		Objective string `json:"objective"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if strings.TrimSpace(input.Objective) == "" || len(input.Objective) > domain.MaxIntelligenceTextLength {
		writeAPIError(w, http.StatusBadRequest, "invalid_reasoning_request", "objective is required and bounded")
		return
	}
	event := auditForRequest(r, &id, "reasoning_run", "started", "bounded infrastructure reasoning started")
	if err := s.audit(r.Context(), event); err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "audit_unavailable", "reasoning was not started because audit recording failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	result, err := s.reasoning.Run(ctx, reasoningapp.RunRequest{ServerID: id, Requester: fmt.Sprintf("%s:%d", actor.Type, actor.ID), Objective: input.Objective, AllowLogEvidence: actor.Can("knowledge.logs.read"), AllowRelationships: actor.Can("knowledge.relationships.read")})
	if err != nil {
		s.store.AddAudit(context.WithoutCancel(r.Context()), &id, "reasoning_run", "error", "bounded infrastructure reasoning failed")
		code, status := "reasoning_failed", http.StatusBadGateway
		if errors.Is(err, reasoningapp.ErrProviderUnavailable) {
			code, status = "provider_not_configured", http.StatusServiceUnavailable
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			code, status = "reasoning_timeout", http.StatusGatewayTimeout
		}
		writeAPIError(w, status, code, "reasoning could not be completed")
		return
	}
	s.store.AddAudit(r.Context(), &id, "reasoning_run", "success", "bounded infrastructure reasoning completed")
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

func (s *Server) authorizeReasoningServer(w http.ResponseWriter, r *http.Request, permission string) (int64, domain.Actor, bool) {
	if !requirePermission(w, r, permission) {
		return 0, domain.Actor{}, false
	}
	id, ok := parseID(w, r)
	if !ok {
		return 0, domain.Actor{}, false
	}
	actor, _ := identity.ActorFromContext(r.Context())
	if !actor.CanServer(id) {
		writeAPIError(w, http.StatusForbidden, "permission_denied", "permission denied")
		return 0, actor, false
	}
	if _, err := s.store.GetServer(r.Context(), id); err != nil {
		s.storeError(w, err)
		return 0, actor, false
	}
	return id, actor, true
}
