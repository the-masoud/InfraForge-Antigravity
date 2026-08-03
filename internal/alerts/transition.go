package alerts

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/infraforge/infraforge/internal/domain"
)

type TransitionStatus string

const (
	TransitionApplied TransitionStatus = "applied"
	TransitionNoOp    TransitionStatus = "no_op"
)

type TransitionRequest struct {
	RuleID     int64
	InstanceID int64
	SampleID   *int64
	Decision   EvaluationDecision
}

type TransitionResult struct {
	Status   TransitionStatus
	Instance domain.AlertInstance
	Event    *domain.AlertEvent
}

type TransitionRepository interface {
	ApplyAlertTransition(context.Context, TransitionRequest) (TransitionResult, error)
}

type TransitionService struct {
	repository TransitionRepository
}

func NewTransitionService(repository TransitionRepository) *TransitionService {
	return &TransitionService{repository: repository}
}

func (s *TransitionService) Apply(ctx context.Context, request TransitionRequest) (TransitionResult, error) {
	if s == nil || s.repository == nil {
		return TransitionResult{}, errors.New("alert transition repository is required")
	}
	if err := ValidateTransitionRequest(request); err != nil {
		return TransitionResult{}, err
	}
	return s.repository.ApplyAlertTransition(ctx, request)
}

func ValidateTransitionRequest(request TransitionRequest) error {
	decision := request.Decision
	if request.RuleID < 1 || request.InstanceID < 1 {
		return errors.New("alert transition rule_id and instance_id must be positive")
	}
	if request.SampleID != nil && *request.SampleID < 1 {
		return errors.New("alert transition sample_id must be positive")
	}
	if decision.ExpectedRuleRevision < 1 || decision.ExpectedInstanceRevision < 1 {
		return errors.New("alert transition expected revisions must be positive")
	}
	if decision.EvaluatedAt.IsZero() {
		return errors.New("alert transition evaluation time is required")
	}
	if !domain.ValidAlertState(decision.NextState) {
		return fmt.Errorf("alert transition next state %q is invalid", decision.NextState)
	}
	if decision.ObservedValue != nil && (math.IsNaN(*decision.ObservedValue) || math.IsInf(*decision.ObservedValue, 0)) {
		return errors.New("alert transition observed value must be finite")
	}
	if decision.Transition == nil {
		return nil
	}
	if decision.ObservationStatus != ObservationValid {
		return errors.New("state transition requires a valid observation")
	}
	if decision.ObservationIdentity == "" || decision.ObservationTimestamp.IsZero() {
		return errors.New("state transition requires observation identity and timestamp")
	}
	if decision.ObservationTimestamp.After(decision.EvaluatedAt) {
		return errors.New("state transition observation cannot follow evaluation time")
	}
	intent := decision.Transition
	if intent.ToState != decision.NextState {
		return errors.New("alert transition intent does not match the desired next state")
	}
	if !supportedPersistentTransition(*intent) {
		return fmt.Errorf("alert transition %s from %s to %s is unsupported",
			intent.Type, intent.FromState, intent.ToState)
	}
	return nil
}

func supportedPersistentTransition(intent TransitionIntent) bool {
	switch intent.Type {
	case domain.AlertEventPendingStarted:
		return intent.FromState == domain.AlertStateOK && intent.ToState == domain.AlertStatePending
	case domain.AlertEventPendingCleared:
		return intent.FromState == domain.AlertStatePending && intent.ToState == domain.AlertStateOK
	case domain.AlertEventFiringStarted:
		return (intent.FromState == domain.AlertStateOK || intent.FromState == domain.AlertStatePending) &&
			intent.ToState == domain.AlertStateFiring
	case domain.AlertEventResolved:
		return intent.FromState == domain.AlertStateFiring && intent.ToState == domain.AlertStateResolved
	default:
		return false
	}
}
