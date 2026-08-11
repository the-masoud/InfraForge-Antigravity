package incidents

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type ServiceVerifier interface {
	CheckServiceStatus(ctx context.Context, serverID int64, serviceName string) (bool, error)
}

type PostRemediationObserver struct {
	store    IncidentEngineStore
	verifier ServiceVerifier
	logger   *slog.Logger
}

func NewPostRemediationObserver(store IncidentEngineStore, verifier ServiceVerifier, logger *slog.Logger) *PostRemediationObserver {
	if logger == nil {
		logger = slog.Default()
	}
	return &PostRemediationObserver{
		store:    store,
		verifier: verifier,
		logger:   logger,
	}
}

func (o *PostRemediationObserver) ObserveAsync(parentCtx context.Context, incidentID string, duration time.Duration) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), duration+5*time.Second)
		defer cancel()

		ticker := time.NewTicker(duration)
		defer ticker.Stop()

		select {
		case <-parentCtx.Done():
			return
		case <-ticker.C:
			inc, err := o.store.GetIncident(ctx, incidentID)
			if err != nil {
				return
			}
			if inc.State != domain.IncidentRemediating {
				return
			}

			healthy := true
			if o.verifier != nil {
				h, err := o.verifier.CheckServiceStatus(ctx, inc.ServerID, inc.Resource)
				if err != nil || !h {
					healthy = false
				}
			}

			if healthy {
				_ = o.store.UpdateIncidentState(ctx, incidentID, domain.IncidentResolved, "")
				_ = o.store.AddIncidentTimelineEvent(ctx, domain.TimelineEvent{
					IncidentID: incidentID,
					EventType:  "post_remediation_observation_passed",
					Summary:    fmt.Sprintf("post-remediation observation passed after %v; incident resolved", duration),
					ActorType:  "autonomous",
					Timestamp:  time.Now().UTC(),
				})
			} else {
				_ = o.store.UpdateIncidentState(ctx, incidentID, domain.IncidentEscalated, "service failed during post-remediation observation window")
				_ = o.store.AddIncidentTimelineEvent(ctx, domain.TimelineEvent{
					IncidentID: incidentID,
					EventType:  "post_remediation_observation_failed",
					Summary:    "service failed during post-remediation observation; incident escalated",
					ActorType:  "autonomous",
					Timestamp:  time.Now().UTC(),
				})
			}
		}
	}()
}
