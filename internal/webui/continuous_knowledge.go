package webui

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	"github.com/infraforge/infraforge/internal/logintelligence"
	"github.com/infraforge/infraforge/internal/store"
)

type continuousRepository interface {
	ListLogEvidence(context.Context, int64, int64, int) ([]domain.PersistentLogEvidence, bool, error)
	UpsertLogEvidence(context.Context, domain.PersistentLogEvidence) (domain.PersistentLogEvidence, error)
	PruneLogEvidence(context.Context, time.Time) (int64, error)
	ListRelationships(context.Context, int64, int64, int, bool) ([]domain.InfrastructureRelationship, bool, error)
	GetDiscoverySchedule(context.Context, int64) (domain.DiscoverySchedule, error)
	SaveDiscoverySchedule(context.Context, domain.DiscoverySchedule, int64) (domain.DiscoverySchedule, error)
}

func (s *Server) phase6Repository(w http.ResponseWriter) (continuousRepository, bool) {
	r, ok := s.store.(continuousRepository)
	if !ok {
		writeAPIError(w, http.StatusServiceUnavailable, "continuous_knowledge_unavailable", "continuous knowledge is unavailable")
	}
	return r, ok
}
func authorizeServerScope(w http.ResponseWriter, r *http.Request, id int64, permission string) bool {
	if !requirePermission(w, r, permission) {
		return false
	}
	if actor, ok := identity.ActorFromContext(r.Context()); ok && !actor.CanServer(id) {
		writeAPIError(w, http.StatusForbidden, "server_scope_denied", "server is outside the authenticated scope")
		return false
	}
	return true
}

func (s *Server) persistentLogs(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok || !authorizeServerScope(w, r, id, "knowledge.logs.read") {
		return
	}
	repo, ok := s.phase6Repository(w)
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit := queryLimit(r)
	items, more, err := repo.ListLogEvidence(r.Context(), id, after, limit)
	if err != nil {
		writeAPIError(w, 500, "log_intelligence_read_failed", "persistent log evidence is unavailable")
		return
	}
	next := int64(0)
	if len(items) > 0 {
		next = items[len(items)-1].ID
	}
	writeJSON(w, 200, map[string]any{"evidence": items, "next": next, "more": more})
}

func (s *Server) refreshPersistentLogs(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok || !authorizeServerScope(w, r, id, "knowledge.logs.read") || !requirePermission(w, r, "operations.read") {
		return
	}
	repo, ok := s.phase6Repository(w)
	if !ok {
		return
	}
	server, allowed := s.authorizeReadOnlySSH(w, r, "log_intelligence_refresh", "/usr/bin/journalctl", []string{"200", "60", "system"})
	if !allowed {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	entries, err := s.ssh.ReadJournal(ctx, server, "", 200, 60, false, "info", false)
	if err != nil {
		s.store.AddAudit(context.WithoutCancel(r.Context()), &id, "log_intelligence_refresh", "error", "bounded persistent log evidence refresh failed")
		s.observabilityError(w, r, id, "log_intelligence_refresh", err)
		return
	}
	normalized, err := logintelligence.Normalize(id, domain.LogSourceSystem, entries, time.Now().UTC())
	if err != nil {
		writeAPIError(w, 500, "log_normalization_failed", "log evidence could not be normalized")
		return
	}
	for _, item := range normalized {
		if _, err = repo.UpsertLogEvidence(r.Context(), item); err != nil {
			writeAPIError(w, 500, "log_persistence_failed", "log evidence could not be persisted")
			return
		}
	}
	_, _ = repo.PruneLogEvidence(r.Context(), time.Now().UTC())
	s.store.AddAudit(r.Context(), &id, "log_intelligence_refresh", "success", "bounded persistent log evidence refreshed")
	writeJSON(w, 200, map[string]any{"persisted": len(normalized), "rawEntries": len(entries), "sanitized": true})
}

func (s *Server) serverRelationships(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok || !authorizeServerScope(w, r, id, "knowledge.relationships.read") {
		return
	}
	repo, ok := s.phase6Repository(w)
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	items, more, err := repo.ListRelationships(r.Context(), id, after, queryLimit(r), false)
	if err != nil {
		writeAPIError(w, 500, "relationship_read_failed", "relationships are unavailable")
		return
	}
	next := int64(0)
	if len(items) > 0 {
		next = items[len(items)-1].ID
	}
	writeJSON(w, 200, map[string]any{"relationships": items, "next": next, "more": more})
}

func (s *Server) getDiscoverySchedule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok || !authorizeServerScope(w, r, id, "discovery.schedule") {
		return
	}
	repo, ok := s.phase6Repository(w)
	if !ok {
		return
	}
	v, err := repo.GetDiscoverySchedule(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, 200, map[string]any{"schedule": nil, "defaults": map[string]any{"enabled": false, "intervalSeconds": 3600}})
		return
	}
	if err != nil {
		writeAPIError(w, 500, "schedule_read_failed", "discovery schedule is unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"schedule": v})
}

func (s *Server) updateDiscoverySchedule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok || !authorizeServerScope(w, r, id, "discovery.schedule") {
		return
	}
	repo, ok := s.phase6Repository(w)
	if !ok {
		return
	}
	var input struct {
		Enabled         bool  `json:"enabled"`
		IntervalSeconds int64 `json:"intervalSeconds"`
		Revision        int64 `json:"revision"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.IntervalSeconds == 0 {
		input.IntervalSeconds = 3600
	}
	now := time.Now().UTC()
	v := domain.DiscoverySchedule{ServerID: id, Enabled: input.Enabled, IntervalSeconds: input.IntervalSeconds, State: "disabled"}
	if input.Enabled {
		v.State = "scheduled"
		next := now.Add(time.Duration(input.IntervalSeconds) * time.Second)
		v.NextRunAt = &next
	}
	if err := domain.ValidateDiscoverySchedule(v); err != nil {
		writeAPIError(w, 400, "invalid_discovery_schedule", err.Error())
		return
	}
	if err := s.audit(r.Context(), auditForRequest(r, &id, "discovery_schedule_update", "started", "recurring discovery schedule update started")); err != nil {
		writeAPIError(w, 503, "audit_unavailable", "schedule was not changed because audit recording failed")
		return
	}
	saved, err := repo.SaveDiscoverySchedule(r.Context(), v, input.Revision)
	if errors.Is(err, store.ErrConflict) {
		writeAPIError(w, 409, "revision_conflict", "schedule was changed concurrently")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "schedule_update_failed", "schedule could not be updated")
		return
	}
	s.store.AddAudit(r.Context(), &id, "discovery_schedule_update", "success", "recurring discovery schedule updated")
	writeJSON(w, 200, map[string]any{"schedule": saved})
}
