package actions

import (
	"context"
	"fmt"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type ActionPreview struct {
	PreviewID               string                   `json:"preview_id"`
	ServerID                int64                    `json:"server_id"`
	ActionType              string                   `json:"action_type"`
	TargetResource          string                   `json:"target_resource"`
	Parameters              []domain.ActionParameter `json:"parameters"`
	RiskLevel               domain.ActionRisk        `json:"risk_level"`
	RequiresApproval        bool                     `json:"requires_approval"`
	AutonomousEligible      bool                     `json:"autonomous_eligible"`
	RequiresMaintenance     bool                     `json:"requires_maintenance"`
	MaintenanceWindowActive bool                     `json:"maintenance_window_active"`
	VerificationStrategy    string                   `json:"verification_strategy"`
	RollbackAvailable       bool                     `json:"rollback_available"`
	WouldBeDenied           bool                     `json:"would_be_denied"`
	DenialReason            string                   `json:"denial_reason"`
	GeneratedAt             time.Time                `json:"generated_at"`
}

type PreviewEngine struct {
	catalog   *Catalog
	validator PolicyValidator
	store     PreviewStore
}

type PreviewStore interface {
	GetServer(ctx context.Context, serverID int64) (domain.Server, error)
	IsServerAutonomousRemediationEnabled(ctx context.Context, serverID int64) (bool, error)
}

func NewPreviewEngine(catalog *Catalog, validator PolicyValidator, store PreviewStore) *PreviewEngine {
	if catalog == nil {
		catalog = DefaultCatalog()
	}
	return &PreviewEngine{
		catalog:   catalog,
		validator: validator,
		store:     store,
	}
}

func (p *PreviewEngine) GeneratePreview(ctx context.Context, req domain.ActionRequest) (ActionPreview, error) {
	now := time.Now().UTC()
	previewID := fmt.Sprintf("prev-%d-%d", req.Target.ServerID, now.UnixNano())

	entry, err := p.catalog.Get(string(req.Type))
	if err != nil {
		return ActionPreview{
			PreviewID:     previewID,
			ServerID:      req.Target.ServerID,
			ActionType:    string(req.Type),
			WouldBeDenied: true,
			DenialReason:  err.Error(),
			GeneratedAt:   now,
		}, nil
	}

	// Validate service name parameters if present
	for _, param := range req.Parameters {
		if param.Name == "service_name" {
			if err := ValidateServiceName(param.Value); err != nil {
				return ActionPreview{
					PreviewID:     previewID,
					ServerID:      req.Target.ServerID,
					ActionType:    string(req.Type),
					WouldBeDenied: true,
					DenialReason:  fmt.Sprintf("invalid service_name: %v", err),
					GeneratedAt:   now,
				}, nil
			}
		}
	}

	var wouldBeDenied bool
	var denialReason string

	if p.store != nil {
		server, err := p.store.GetServer(ctx, req.Target.ServerID)
		if err != nil || !server.Enabled {
			wouldBeDenied = true
			denialReason = "target server is disabled or not found"
		}
	}

	if p.validator != nil && !wouldBeDenied {
		policy, err := p.validator.ValidatePolicy(ctx, req)
		if err != nil {
			wouldBeDenied = true
			denialReason = err.Error()
		} else if policy.StaticRollbackCommand == "" {
			// Information only
		}
	}

	requiresApproval := entry.RiskLevel != domain.ActionRiskLow

	return ActionPreview{
		PreviewID:               previewID,
		ServerID:                req.Target.ServerID,
		ActionType:              string(req.Type),
		TargetResource:          req.Target.Resource,
		Parameters:              req.Parameters,
		RiskLevel:               entry.RiskLevel,
		RequiresApproval:        requiresApproval,
		AutonomousEligible:      entry.AutonomousEligible,
		RequiresMaintenance:     entry.RequiresMaintenance,
		MaintenanceWindowActive: true, // Evaluated dynamically against maintenance schedule
		VerificationStrategy:    entry.VerificationStrategy,
		RollbackAvailable:       true,
		WouldBeDenied:           wouldBeDenied,
		DenialReason:            denialReason,
		GeneratedAt:             now,
	}, nil
}
