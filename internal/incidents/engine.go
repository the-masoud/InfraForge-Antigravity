package incidents

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/actions"
	"github.com/infraforge/infraforge/internal/domain"
)

type IncidentEngineStore interface {
	CreateIncident(ctx context.Context, inc domain.Incident) error
	GetIncident(ctx context.Context, incidentID string) (domain.Incident, error)
	ListIncidents(ctx context.Context, serverID int64, limit int) ([]domain.Incident, error)
	UpdateIncidentState(ctx context.Context, incidentID string, state domain.IncidentState, escalationReason string) error
	AddIncidentTimelineEvent(ctx context.Context, event domain.TimelineEvent) error
	GetServer(ctx context.Context, serverID int64) (domain.Server, error)
	GetServerAutonomyMode(ctx context.Context, serverID int64) (domain.AutonomyMode, error)
	SaveAutonomousDecision(ctx context.Context, dec domain.AutonomousDecision) error
}

type IncidentEngine struct {
	store          IncidentEngineStore
	autonomyEngine *actions.AutonomyEngine
	actionEngine   *actions.ActionEngine
	mu             sync.Mutex
}

func NewIncidentEngine(store IncidentEngineStore, autonomyEngine *actions.AutonomyEngine, actionEngine *actions.ActionEngine) *IncidentEngine {
	return &IncidentEngine{
		store:          store,
		autonomyEngine: autonomyEngine,
		actionEngine:   actionEngine,
	}
}

func (e *IncidentEngine) ProcessServiceFailureSignal(ctx context.Context, serverID int64, serviceName, failureReason string) (domain.Incident, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now().UTC()
	resource := serviceName + ".service"

	// 1. Deduplication: Check for existing open/investigating incident on same (server_id, resource)
	existing, err := e.store.ListIncidents(ctx, serverID, 20)
	if err == nil {
		for _, inc := range existing {
			if inc.Resource == resource && (inc.State == domain.IncidentOpen || inc.State == domain.IncidentInvestigating || inc.State == domain.IncidentActionProposed || inc.State == domain.IncidentRemediating) {
				// Deduplicated to existing incident
				_ = e.store.AddIncidentTimelineEvent(ctx, domain.TimelineEvent{
					EventID:     fmt.Sprintf("ev-%d-%d", serverID, now.UnixNano()),
					IncidentID:  inc.IncidentID,
					EventType:   "signal_deduplicated",
					Summary:     fmt.Sprintf("Repeated failure signal received for %s: %s", serviceName, failureReason),
					ActorType:   "system",
					DetailsJSON: "{}",
					Timestamp:   now,
				})
				return inc, nil
			}
		}
	}

	// 2. Create new Incident
	incID := fmt.Sprintf("inc-%d-%d", serverID, now.UnixNano())
	inc := domain.Incident{
		IncidentID:             incID,
		ServerID:               serverID,
		Resource:               resource,
		IncidentType:           "service_unhealthy",
		Severity:               domain.SeverityMedium,
		State:                  domain.IncidentOpen,
		OpenedAt:               now,
		UpdatedAt:              now,
		Evidence:               []string{fmt.Sprintf("Service %s failed: %s", serviceName, failureReason)},
		RelatedActionIDs:       []string{},
		AutonomousAttemptCount: 0,
	}

	if err := e.store.CreateIncident(ctx, inc); err != nil {
		return domain.Incident{}, fmt.Errorf("create incident: %w", err)
	}

	_ = e.store.AddIncidentTimelineEvent(ctx, domain.TimelineEvent{
		EventID:     fmt.Sprintf("ev-%d-%d", serverID, now.UnixNano()),
		IncidentID:  incID,
		EventType:   "incident_detected",
		Summary:     fmt.Sprintf("Service unhealthy incident detected for %s", serviceName),
		ActorType:   "system",
		DetailsJSON: "{}",
		Timestamp:   now,
	})

	// 3. Evaluate Autonomous Decision
	if e.autonomyEngine != nil {
		policy := domain.ActionPolicy{
			PolicyID:              "policy-autonomy-default",
			Mode:                  domain.ActionPolicyAutonomous,
			AllowedActions:        []domain.ActionType{domain.ActionRestartService},
			MaximumRisk:           domain.ActionRiskModerate,
			StaticRollbackCommand: "",
		}

		dec, _ := e.autonomyEngine.EvaluateAutonomousEligibility(ctx, inc, string(domain.ActionRestartService), policy)

		_ = e.store.AddIncidentTimelineEvent(ctx, domain.TimelineEvent{
			EventID:     fmt.Sprintf("ev-dec-%d-%d", serverID, now.UnixNano()),
			IncidentID:  incID,
			EventType:   "autonomous_decision",
			Summary:     fmt.Sprintf("Autonomous decision %s (%s): %s", dec.DecisionCode, dec.AutonomyMode, dec.ReasonSummary),
			ActorType:   "autonomous",
			DetailsJSON: fmt.Sprintf(`{"decision_code":"%s","mode":"%s","would_execute":%v}`, dec.DecisionCode, dec.AutonomyMode, dec.WouldExecute),
			Timestamp:   now,
		})

		// Handle SHADOW mode: Record WOULD_EXECUTE decision with ZERO SSH mutation calls
		if dec.DecisionCode == domain.DecisionShadowOnly {
			_ = e.store.UpdateIncidentState(ctx, incID, domain.IncidentActionProposed, "")
			return e.store.GetIncident(ctx, incID)
		}

		// Handle ACTIVE mode: Execute controlled action via ActionEngine
		if dec.DecisionCode == domain.DecisionAllowActive && e.actionEngine != nil {
			_ = e.store.UpdateIncidentState(ctx, incID, domain.IncidentRemediating, "")
			req := domain.ActionRequest{
				RequestID: fmt.Sprintf("req-auto-%d-%d", serverID, now.UnixNano()),
				Target:    domain.ActionTarget{ServerID: serverID, ResourceType: "service", Resource: resource},
				Type:      domain.ActionRestartService,
				Parameters: []domain.ActionParameter{
					{Name: "service_name", Type: domain.ActionParameterString, Value: serviceName},
				},
				Reason:         fmt.Sprintf("autonomous remediation for incident %s", incID),
				Confidence:     1.0,
				Risk:           domain.ActionRiskModerate,
				Scope:          domain.ActionScope{ServerIDs: []int64{serverID}, Resources: []string{resource}},
				ExpectedResult: "active",
				RequestedAt:    now,
			}

			execRes, verifRes, err := e.actionEngine.SubmitAndExecute(ctx, req, "autonomous-agent", "autonomous-authorizer", "autonomous execution")

			if err == nil && verifRes.Outcome == domain.VerificationResolved {
				_ = e.store.UpdateIncidentState(ctx, incID, domain.IncidentResolved, "")
				_ = e.store.AddIncidentTimelineEvent(ctx, domain.TimelineEvent{
					EventID:     fmt.Sprintf("ev-res-%d-%d", serverID, now.UnixNano()),
					IncidentID:  incID,
					EventType:   "incident_resolved",
					Summary:     "Autonomous remediation succeeded and post-action verification confirmed service active",
					ActorType:   "autonomous",
					DetailsJSON: "{}",
					Timestamp:   time.Now().UTC(),
				})
			} else {
				// Verification failed or execution error -> Escalate immediately (no blind retries)
				escReason := "autonomous remediation verification failed or produced error"
				if err != nil {
					escReason = err.Error()
				}
				_ = e.store.UpdateIncidentState(ctx, incID, domain.IncidentEscalated, escReason)
				_ = e.store.AddIncidentTimelineEvent(ctx, domain.TimelineEvent{
					EventID:     fmt.Sprintf("ev-esc-%d-%d", serverID, now.UnixNano()),
					IncidentID:  incID,
					EventType:   "incident_escalated",
					Summary:     fmt.Sprintf("Incident escalated to human operator: %s", escReason),
					ActorType:   "system",
					DetailsJSON: fmt.Sprintf(`{"exec_outcome":"%s","verif_outcome":"%s"}`, execRes.Outcome, verifRes.Outcome),
					Timestamp:   time.Now().UTC(),
				})
			}
		}
	}

	return e.store.GetIncident(ctx, incID)
}
