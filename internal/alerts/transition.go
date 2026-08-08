package alerts

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type TransitionStatus string

const (
	TransitionNoOp              TransitionStatus = "no_op"
	TransitionCheckpointApplied TransitionStatus = "checkpoint_applied"
	TransitionApplied           TransitionStatus = "transition_applied"
)

type DecisionClassification string

const (
	DecisionTrueNoOp        DecisionClassification = "no_op"
	DecisionCheckpoint      DecisionClassification = "checkpoint"
	DecisionStateTransition DecisionClassification = "transition"
)

type TransitionRequest struct {
	RuleID         int64
	InstanceID     int64
	SampleID       *int64
	Observation    *ObservationReference
	DerivedAbsence *DerivedAbsenceEvidence
	Decision       EvaluationDecision
}

type ObservationReference struct {
	Source          domain.AlertObservationSource
	SourceID        int64
	SourceTimestamp time.Time
}

func CanonicalObservationIdentity(reference ObservationReference) (string, error) {
	if err := ValidateObservationReference(reference); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s:%d", reference.Source, reference.SourceID), nil
}

func ValidateObservationReference(reference ObservationReference) error {
	if reference.Source != domain.AlertObservationMetricsSample && reference.Source != domain.AlertObservationMonitoringHistory {
		return fmt.Errorf("alert observation source %q is unsupported", reference.Source)
	}
	if reference.SourceID < 1 {
		return errors.New("alert observation source_id must be positive")
	}
	if reference.SourceTimestamp.IsZero() {
		return errors.New("alert observation source timestamp is required")
	}
	return nil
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
	if request.Observation != nil && request.DerivedAbsence != nil {
		return errors.New("alert transition cannot mix real-source and derived-absence provenance")
	}
	if request.DerivedAbsence != nil {
		if err := ValidateDerivedAbsenceEvidence(*request.DerivedAbsence); err != nil {
			return err
		}
		if request.SampleID != nil {
			return errors.New("derived absence cannot use a metrics sample cursor")
		}
		if decision.ObservationStatus != ObservationVerifiedAbsence {
			return errors.New("derived absence requires verified-absence decision status")
		}
		if decision.ObservationIdentity != request.DerivedAbsence.Identity {
			return errors.New("alert decision absence identity does not match its typed evidence")
		}
		if !decision.ObservationTimestamp.IsZero() {
			return errors.New("derived absence decision cannot contain a source timestamp")
		}
		if !decision.EvaluatedAt.Equal(request.DerivedAbsence.EvaluatedAt) {
			return errors.New("alert decision evaluation time does not match derived evidence")
		}
	}
	if request.Observation != nil {
		identity, err := CanonicalObservationIdentity(*request.Observation)
		if err != nil {
			return err
		}
		if decision.ObservationIdentity != identity {
			return errors.New("alert decision observation identity does not match its typed reference")
		}
		if !decision.ObservationTimestamp.Equal(request.Observation.SourceTimestamp) {
			return errors.New("alert decision observation timestamp does not match its typed reference")
		}
		if decision.ObservationStatus != ObservationValid {
			return errors.New("missing or invalid alert decision cannot have a source reference")
		}
	}
	switch decision.ObservationStatus {
	case ObservationValid:
		if decision.ObservationIdentity == "" || decision.ObservationTimestamp.IsZero() {
			return errors.New("valid alert decision requires observation identity and timestamp")
		}
		if decision.ObservationTimestamp.After(decision.EvaluatedAt) {
			return errors.New("alert decision observation cannot follow evaluation time")
		}
		if request.Observation == nil {
			return errors.New("valid alert decision requires a typed observation reference")
		}
	case ObservationMissing, ObservationInvalid:
		if decision.ObservedValue != nil {
			return errors.New("missing or invalid alert decision cannot contain an observed value")
		}
		if request.SampleID != nil {
			return errors.New("missing or invalid alert decision cannot have a metrics sample cursor")
		}
		if request.DerivedAbsence != nil {
			return errors.New("missing or invalid alert decision cannot have derived absence evidence")
		}
	case ObservationVerifiedAbsence:
		if request.DerivedAbsence == nil {
			return errors.New("verified absence decision requires typed derived evidence")
		}
		if request.Observation != nil || request.SampleID != nil || decision.ObservedValue != nil {
			return errors.New("verified absence decision contains mixed provenance")
		}
	default:
		return fmt.Errorf("alert transition observation status %q is invalid", decision.ObservationStatus)
	}
	if decision.Transition == nil {
		return nil
	}
	if decision.ObservationStatus != ObservationValid && decision.ObservationStatus != ObservationVerifiedAbsence {
		return errors.New("state transition requires a valid observation")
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

// ClassifyTransitionDecision compares a decision with the persisted instance.
// Alert state changes require a matching event intent. Same-state lifecycle or
// evaluation-cursor changes are checkpoints and deliberately create no event.
func ClassifyTransitionDecision(
	current domain.AlertInstance,
	request TransitionRequest,
) (DecisionClassification, domain.AlertInstance, error) {
	if err := ValidateTransitionRequest(request); err != nil {
		return "", domain.AlertInstance{}, err
	}
	if current.ID != request.InstanceID || current.RuleID != request.RuleID {
		return "", domain.AlertInstance{}, errors.New("alert transition instance does not match the request")
	}

	desired := current
	desired.State = request.Decision.NextState
	desired.FirstBreachAt = cloneTime(request.Decision.Lifecycle.FirstBreachAt)
	desired.FiringAt = cloneTime(request.Decision.Lifecycle.FiringAt)
	desired.RecoveryStartedAt = cloneTime(request.Decision.Lifecycle.RecoveryStartedAt)
	desired.ResolvedAt = cloneTime(request.Decision.Lifecycle.ResolvedAt)
	desired.LastEvaluatedSampleID = cloneInt64(request.SampleID)
	desired.LastEvaluatedAt = timePointer(request.Decision.EvaluatedAt)
	desired.LastObservedValue = cloneFloat(request.Decision.ObservedValue)
	if request.Observation != nil {
		desired.LastObservation = &domain.AlertObservationWatermark{
			Source: request.Observation.Source, SourceID: request.Observation.SourceID,
			SourceAt: request.Observation.SourceTimestamp,
		}
	} else {
		desired.LastObservation = cloneObservationWatermark(current.LastObservation)
	}
	if err := domain.ValidateAlertInstance(desired); err != nil {
		return "", domain.AlertInstance{}, fmt.Errorf("validate desired alert instance: %w", err)
	}

	intent := request.Decision.Transition
	stateChanged := current.State != desired.State
	if intent == nil {
		if stateChanged {
			return "", domain.AlertInstance{}, errors.New("alert state change requires a transition intent")
		}
		if alertInstanceDecisionFieldsEqual(current, desired) {
			return DecisionTrueNoOp, desired, nil
		}
		return DecisionCheckpoint, desired, nil
	}
	if !stateChanged {
		return "", domain.AlertInstance{}, errors.New("transition intent requires an alert state change")
	}
	if intent.FromState != current.State || intent.ToState != desired.State {
		return "", domain.AlertInstance{}, errors.New("transition intent states do not match the current and desired states")
	}
	return DecisionStateTransition, desired, nil
}

func alertInstanceDecisionFieldsEqual(left, right domain.AlertInstance) bool {
	return left.State == right.State &&
		timePointersEqual(left.FirstBreachAt, right.FirstBreachAt) &&
		timePointersEqual(left.FiringAt, right.FiringAt) &&
		timePointersEqual(left.RecoveryStartedAt, right.RecoveryStartedAt) &&
		timePointersEqual(left.ResolvedAt, right.ResolvedAt) &&
		int64PointersEqual(left.LastEvaluatedSampleID, right.LastEvaluatedSampleID) &&
		timePointersEqual(left.LastEvaluatedAt, right.LastEvaluatedAt) &&
		floatPointersEqual(left.LastObservedValue, right.LastObservedValue) &&
		observationWatermarksEqual(left.LastObservation, right.LastObservation)
}

func observationWatermarksEqual(left, right *domain.AlertObservationWatermark) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Source == right.Source && left.SourceID == right.SourceID && left.SourceAt.Equal(right.SourceAt)
}

func cloneObservationWatermark(value *domain.AlertObservationWatermark) *domain.AlertObservationWatermark {
	if value == nil {
		return nil
	}
	copyOf := *value
	return &copyOf
}

func timePointersEqual(left, right *time.Time) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Equal(*right)
}

func int64PointersEqual(left, right *int64) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func floatPointersEqual(left, right *float64) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copyOf := *value
	return &copyOf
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
