package webui

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/store"
)

func (s *Server) discoverServer(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "operations.write") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if actor, exists := identity.ActorFromContext(r.Context()); exists && !actor.CanServer(id) {
		writeAPIError(w, http.StatusForbidden, "server_scope_denied", "server is outside the authenticated scope")
		return
	}
	if s.discovery == nil || s.policy == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "discovery_unavailable", "discovery service is unavailable")
		return
	}
	server, err := s.store.GetServer(r.Context(), id)
	if err != nil {
		s.storeError(w, err)
		return
	}
	actor, _ := identity.ActorFromContext(r.Context())
	decision, err := s.policy.Authorize(r.Context(), actor, controlpolicy.Operation{Name: "server_discover", ServerID: id, ServerName: server.Name, Host: server.Host, Risk: "read"}, 0)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, "policy_denied", "discovery is not permitted for this server")
		return
	}
	event := auditForRequest(r, &id, "server_discover", "started", "read-only infrastructure discovery started")
	event.PolicyDecision = decision.PolicyName
	event.PayloadDigest = decision.Digest
	if err := s.audit(r.Context(), event); err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "audit_unavailable", "discovery was not started because audit recording failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	targetNetworks := decision.TargetCIDRs
	if len(targetNetworks) == 0 {
		targetNetworks = s.networks
	}
	result, err := s.discovery.DiscoverServer(ctx, id, targetNetworks)
	if err != nil {
		s.store.AddAudit(context.WithoutCancel(r.Context()), &id, "server_discover", "error", "read-only infrastructure discovery failed")
		code := "discovery_failed"
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			code = "discovery_timeout"
			status = http.StatusGatewayTimeout
		}
		writeAPIError(w, status, code, err.Error())
		return
	}
	s.store.AddAudit(r.Context(), &id, "server_discover", result.Run.OverallOutcome, "read-only infrastructure discovery completed")
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

func (s *Server) serverIntelligence(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.read") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if actor, exists := identity.ActorFromContext(r.Context()); exists && !actor.CanServer(id) {
		writeAPIError(w, http.StatusForbidden, "server_scope_denied", "server is outside the authenticated scope")
		return
	}
	repository, available := s.store.(interface {
		ServerIntelligence(context.Context, int64, int) (domain.ServerIntelligence, error)
	})
	if !available {
		writeAPIError(w, http.StatusNotImplemented, "intelligence_unavailable", "server intelligence is unavailable")
		return
	}
	value, err := repository.ServerIntelligence(r.Context(), id, 200)
	if err != nil {
		s.storeError(w, err)
		return
	}
	if actor, exists := identity.ActorFromContext(r.Context()); exists {
		if !actor.Can("knowledge.logs.read") {
			value.LogEvidence = nil
		}
		if !actor.Can("knowledge.relationships.read") {
			value.Relationships = nil
		}
		if !actor.Can("discovery.schedule") {
			value.DiscoverySchedule = nil
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"intelligence": value})
}

func (s *Server) serverInventory(w http.ResponseWriter, r *http.Request) {
	if !requirePermission(w, r, "servers.read") {
		return
	}
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if actor, exists := identity.ActorFromContext(r.Context()); exists && !actor.CanServer(id) {
		writeAPIError(w, http.StatusForbidden, "server_scope_denied", "server is outside the authenticated scope")
		return
	}
	var scope domain.DiscoveryCapability
	switch r.PathValue("scope") {
	case "services":
		scope = domain.DiscoveryCapabilityServices
	case "packages":
		scope = domain.DiscoveryCapabilityInstalledPackages
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_inventory_scope", "inventory scope must be services or packages")
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	repository, available := s.store.(interface {
		ListInventory(context.Context, int64, domain.DiscoveryCapability, int64, int) ([]domain.InventoryItem, bool, error)
	})
	if !available {
		writeAPIError(w, http.StatusNotImplemented, "inventory_unavailable", "server inventory is unavailable")
		return
	}
	items, more, err := repository.ListInventory(r.Context(), id, scope, after, limit)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.storeError(w, err)
		} else {
			writeAPIError(w, http.StatusInternalServerError, "inventory_unavailable", "inventory is unavailable")
		}
		return
	}
	next := int64(0)
	if len(items) > 0 {
		next = items[len(items)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next": next, "more": more})
}
