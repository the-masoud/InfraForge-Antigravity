package actions

import (
	"context"
	"fmt"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type AutonomyEngine struct {
	catalog *Catalog
	store   AutonomyStore
}

type AutonomyStore interface {
	GetServerAutonomyMode(ctx context.Context, serverID int64) (domain.AutonomyMode, error)
	GetServer(ctx context.Context, serverID int64) (domain.Server, error)
	SaveAutonomousDecision(ctx context.Context, dec domain.AutonomousDecision) error
	GetServerAutonomySuspension(ctx context.Context, serverID int64) (bool, *time.Time, error)
	IsMaintenanceWindowActive(ctx context.Context, serverID int64) (bool, error)
}

func NewAutonomyEngine(catalog *Catalog, store AutonomyStore) *AutonomyEngine {
	if catalog == nil {
		catalog = DefaultCatalog()
	}
	return &AutonomyEngine{
		catalog: catalog,
		store:   store,
	}
}

func (e *AutonomyEngine) EvaluateAutonomousEligibility(
	ctx context.Context,
	inc domain.Incident,
	proposedActionType string,
	policy domain.ActionPolicy,
) (domain.AutonomousDecision, error) {
	now := time.Now().UTC()
	decisionID := fmt.Sprintf("autodec-%d-%d", inc.ServerID, now.UnixNano())

	mode, err := e.store.GetServerAutonomyMode(ctx, inc.ServerID)
	if err != nil || mode == domain.AutonomyOff {
		dec := domain.AutonomousDecision{
			DecisionID:         decisionID,
			IncidentID:         inc.IncidentID,
			ServerID:           inc.ServerID,
			AutonomyMode:       domain.AutonomyOff,
			DecisionCode:       domain.DecisionDeny,
			ReasonCode:         "AUTONOMY_OFF",
			ReasonSummary:      "server autonomy mode is OFF",
			ProposedActionType: proposedActionType,
			WouldExecute:       false,
			CreatedAt:          now,
		}
		_ = e.store.SaveAutonomousDecision(ctx, dec)
		return dec, nil
	}

	// Gate 2: Catalog check
	entry, err := e.catalog.Get(proposedActionType)
	if err != nil || !entry.AutonomousEligible {
		dec := domain.AutonomousDecision{
			DecisionID:         decisionID,
			IncidentID:         inc.IncidentID,
			ServerID:           inc.ServerID,
			AutonomyMode:       mode,
			DecisionCode:       domain.DecisionDeny,
			ReasonCode:         "ACTION_NOT_ELIGIBLE",
			ReasonSummary:      fmt.Sprintf("action type %s is not eligible for autonomous execution", proposedActionType),
			ProposedActionType: proposedActionType,
			WouldExecute:       false,
			CreatedAt:          now,
		}
		_ = e.store.SaveAutonomousDecision(ctx, dec)
		return dec, nil
	}

	// Gate 3: Incident attempt bound (at most 1 attempt per incident)
	if inc.AutonomousAttemptCount >= 1 {
		dec := domain.AutonomousDecision{
			DecisionID:         decisionID,
			IncidentID:         inc.IncidentID,
			ServerID:           inc.ServerID,
			AutonomyMode:       mode,
			DecisionCode:       domain.DecisionDeny,
			ReasonCode:         "ATTEMPT_LIMIT_EXCEEDED",
			ReasonSummary:      "incident has already consumed its single permitted autonomous remediation attempt",
			ProposedActionType: proposedActionType,
			WouldExecute:       false,
			CreatedAt:          now,
		}
		_ = e.store.SaveAutonomousDecision(ctx, dec)
		return dec, nil
	}

	// Gate 4: Circuit breaker safety suspension check
	if suspended, until, err := e.store.GetServerAutonomySuspension(ctx, inc.ServerID); err == nil && suspended {
		dec := domain.AutonomousDecision{
			DecisionID:         decisionID,
			IncidentID:         inc.IncidentID,
			ServerID:           inc.ServerID,
			AutonomyMode:       mode,
			DecisionCode:       domain.DecisionDeny,
			ReasonCode:         "CIRCUIT_BREAKER_SUSPENDED",
			ReasonSummary:      fmt.Sprintf("autonomous remediation is suspended on server %d until %v due to safety circuit breaker", inc.ServerID, until),
			ProposedActionType: proposedActionType,
			WouldExecute:       false,
			CreatedAt:          now,
		}
		_ = e.store.SaveAutonomousDecision(ctx, dec)
		return dec, nil
	}

	// Gate 5: Maintenance window schedule check
	if active, err := e.store.IsMaintenanceWindowActive(ctx, inc.ServerID); err == nil && !active {
		dec := domain.AutonomousDecision{
			DecisionID:         decisionID,
			IncidentID:         inc.IncidentID,
			ServerID:           inc.ServerID,
			AutonomyMode:       mode,
			DecisionCode:       domain.DecisionDeny,
			ReasonCode:         "MAINTENANCE_WINDOW_INACTIVE",
			ReasonSummary:      fmt.Sprintf("target server %d is outside scheduled maintenance window", inc.ServerID),
			ProposedActionType: proposedActionType,
			WouldExecute:       false,
			CreatedAt:          now,
		}
		_ = e.store.SaveAutonomousDecision(ctx, dec)
		return dec, nil
	}

	// Gate 4: SHADOW mode check
	if mode == domain.AutonomyShadow {
		dec := domain.AutonomousDecision{
			DecisionID:         decisionID,
			IncidentID:         inc.IncidentID,
			ServerID:           inc.ServerID,
			AutonomyMode:       domain.AutonomyShadow,
			DecisionCode:       domain.DecisionShadowOnly,
			ReasonCode:         "SHADOW_WOULD_EXECUTE",
			ReasonSummary:      "all safety gates passed; decision recorded in SHADOW mode (zero SSH mutation calls)",
			ProposedActionType: proposedActionType,
			WouldExecute:       true,
			CreatedAt:          now,
		}
		_ = e.store.SaveAutonomousDecision(ctx, dec)
		return dec, nil
	}

	// Gate 5: ACTIVE mode allow
	dec := domain.AutonomousDecision{
		DecisionID:         decisionID,
		IncidentID:         inc.IncidentID,
		ServerID:           inc.ServerID,
		AutonomyMode:       domain.AutonomyActive,
		DecisionCode:       domain.DecisionAllowActive,
		ReasonCode:         "ACTIVE_APPROVED",
		ReasonSummary:      "all safety gates passed; approved for bounded autonomous execution",
		ProposedActionType: proposedActionType,
		WouldExecute:       true,
		CreatedAt:          now,
	}
	_ = e.store.SaveAutonomousDecision(ctx, dec)
	return dec, nil
}
