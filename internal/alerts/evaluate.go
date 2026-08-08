package alerts

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type ObservationStatus string

const (
	ObservationValid           ObservationStatus = "valid"
	ObservationMissing         ObservationStatus = "missing"
	ObservationInvalid         ObservationStatus = "invalid"
	ObservationVerifiedAbsence ObservationStatus = "verified_absence"
)

type DerivedAbsenceKind string

const (
	DerivedAbsenceNoMonitoringData DerivedAbsenceKind = "no_monitoring_data"
	MaxDerivedAbsenceFreshness                        = 30 * 24 * time.Hour
)

type DerivedAbsenceEvidence struct {
	Kind        DerivedAbsenceKind
	ServerID    int64
	Cutoff      time.Time
	EvaluatedAt time.Time
	Identity    string
}

func NewDerivedAbsenceEvidence(serverID int64, evaluatedAt time.Time, freshness time.Duration) (DerivedAbsenceEvidence, error) {
	evidence := DerivedAbsenceEvidence{
		Kind: DerivedAbsenceNoMonitoringData, ServerID: serverID,
		EvaluatedAt: evaluatedAt.UTC(), Cutoff: evaluatedAt.UTC().Add(-freshness),
	}
	evidence.Identity = CanonicalDerivedAbsenceIdentity(evidence.Kind, evidence.ServerID, evidence.Cutoff)
	if err := ValidateDerivedAbsenceEvidence(evidence); err != nil {
		return DerivedAbsenceEvidence{}, err
	}
	return evidence, nil
}

func CanonicalDerivedAbsenceIdentity(kind DerivedAbsenceKind, serverID int64, cutoff time.Time) string {
	return fmt.Sprintf("derived_absence:%s:%d:%s", kind, serverID, cutoff.UTC().Format(time.RFC3339Nano))
}

func ValidateDerivedAbsenceEvidence(evidence DerivedAbsenceEvidence) error {
	if evidence.Kind != DerivedAbsenceNoMonitoringData {
		return fmt.Errorf("derived absence kind %q is unsupported", evidence.Kind)
	}
	if evidence.ServerID < 1 {
		return errors.New("derived absence server_id must be positive")
	}
	if evidence.Cutoff.IsZero() || evidence.EvaluatedAt.IsZero() {
		return errors.New("derived absence cutoff and evaluation time are required")
	}
	if evidence.Cutoff.After(evidence.EvaluatedAt) {
		return errors.New("derived absence cutoff cannot follow evaluation time")
	}
	freshness := evidence.EvaluatedAt.Sub(evidence.Cutoff)
	if freshness <= 0 || freshness > MaxDerivedAbsenceFreshness {
		return fmt.Errorf("derived absence freshness must be positive and at most %s", MaxDerivedAbsenceFreshness)
	}
	canonical := CanonicalDerivedAbsenceIdentity(evidence.Kind, evidence.ServerID, evidence.Cutoff)
	if evidence.Identity != canonical {
		return errors.New("derived absence identity is not canonical")
	}
	return nil
}

type Observation struct {
	Status         ObservationStatus
	Identity       string
	ObservedAt     time.Time
	ExpiresAt      time.Time
	Value          *float64
	Condition      *bool
	DerivedAbsence *DerivedAbsenceEvidence
}

type DecisionReason string

const (
	DecisionNoChange           DecisionReason = "no_change"
	DecisionRuleDisabled       DecisionReason = "rule_disabled"
	DecisionObservationMissing DecisionReason = "observation_missing"
	DecisionObservationInvalid DecisionReason = "observation_invalid"
	DecisionObservationStale   DecisionReason = "observation_stale"
	DecisionHealthy            DecisionReason = "healthy"
	DecisionBreachPending      DecisionReason = "breach_pending"
	DecisionBreachFiring       DecisionReason = "breach_firing"
	DecisionBreachContinues    DecisionReason = "breach_continues"
	DecisionFiringContinues    DecisionReason = "firing_continues"
	DecisionPendingCleared     DecisionReason = "pending_cleared"
	DecisionRecoveryStarted    DecisionReason = "recovery_started"
	DecisionRecoveryPending    DecisionReason = "recovery_pending"
	DecisionResolved           DecisionReason = "resolved"
)

type LifecycleTimestamps struct {
	FirstBreachAt     *time.Time
	FiringAt          *time.Time
	RecoveryStartedAt *time.Time
	ResolvedAt        *time.Time
}

type TransitionIntent struct {
	Type      domain.AlertEventType
	FromState domain.AlertState
	ToState   domain.AlertState
}

type EvaluationDecision struct {
	NextState                domain.AlertState
	Reason                   DecisionReason
	ExpectedRuleRevision     int64
	ExpectedInstanceRevision int64
	EvaluatedAt              time.Time
	ObservationStatus        ObservationStatus
	ObservationIdentity      string
	ObservationTimestamp     time.Time
	ObservedValue            *float64
	Lifecycle                LifecycleTimestamps
	Transition               *TransitionIntent
}

func Evaluate(
	rule domain.AlertRule,
	instance domain.AlertInstance,
	observation Observation,
	evaluatedAt time.Time,
) (EvaluationDecision, error) {
	if err := validateInput(rule, instance, observation, evaluatedAt); err != nil {
		return EvaluationDecision{}, err
	}

	identity := observation.Identity
	if observation.DerivedAbsence != nil {
		identity = observation.DerivedAbsence.Identity
	}
	decision := EvaluationDecision{
		NextState:                instance.State,
		Reason:                   DecisionNoChange,
		ExpectedRuleRevision:     rule.Revision,
		ExpectedInstanceRevision: instance.Revision,
		EvaluatedAt:              evaluatedAt,
		ObservationStatus:        observation.Status,
		ObservationIdentity:      identity,
		ObservationTimestamp:     observation.ObservedAt,
		Lifecycle:                lifecycleFromInstance(instance),
	}
	if !rule.Enabled {
		decision.Reason = DecisionRuleDisabled
		return decision, nil
	}

	switch observation.Status {
	case ObservationMissing:
		decision.Reason = DecisionObservationMissing
		pauseUnknownTimers(&decision, instance, evaluatedAt)
		return decision, nil
	case ObservationInvalid:
		decision.Reason = DecisionObservationInvalid
		pauseUnknownTimers(&decision, instance, evaluatedAt)
		return decision, nil
	}
	if observation.Status == ObservationValid && !evaluatedAt.Before(observation.ExpiresAt) {
		decision.Reason = DecisionObservationStale
		pauseUnknownTimers(&decision, instance, evaluatedAt)
		return decision, nil
	}

	breached := observation.Status == ObservationVerifiedAbsence || observationBreaches(rule, observation)
	recovered := observationRecovers(rule, observation, breached)
	decision.ObservedValue = cloneFloat(observation.Value)

	switch instance.State {
	case domain.AlertStateOK:
		if !breached {
			decision.Reason = DecisionHealthy
			return decision, nil
		}
		if rule.DurationSeconds == 0 {
			decision.NextState = domain.AlertStateFiring
			decision.Reason = DecisionBreachFiring
			decision.Lifecycle.FirstBreachAt = timePointer(evaluatedAt)
			decision.Lifecycle.FiringAt = timePointer(evaluatedAt)
			decision.Lifecycle.RecoveryStartedAt = nil
			decision.Transition = transition(domain.AlertEventFiringStarted, instance.State, decision.NextState)
			return decision, nil
		}
		startPending(&decision, instance.State, evaluatedAt)
		return decision, nil

	case domain.AlertStatePending:
		if !breached {
			decision.NextState = domain.AlertStateOK
			decision.Reason = DecisionPendingCleared
			decision.Lifecycle.FirstBreachAt = nil
			decision.Lifecycle.RecoveryStartedAt = nil
			decision.Transition = transition(domain.AlertEventPendingCleared, instance.State, decision.NextState)
			return decision, nil
		}
		if elapsed(instance.FirstBreachAt, evaluatedAt) >= time.Duration(rule.DurationSeconds)*time.Second {
			decision.NextState = domain.AlertStateFiring
			decision.Reason = DecisionBreachFiring
			decision.Lifecycle.FiringAt = timePointer(evaluatedAt)
			decision.Lifecycle.RecoveryStartedAt = nil
			decision.Transition = transition(domain.AlertEventFiringStarted, instance.State, decision.NextState)
			return decision, nil
		}
		decision.Reason = DecisionBreachContinues
		return decision, nil

	case domain.AlertStateFiring:
		if !recovered {
			if breached {
				decision.Reason = DecisionBreachContinues
			} else {
				decision.Reason = DecisionFiringContinues
			}
			decision.Lifecycle.RecoveryStartedAt = nil
			return decision, nil
		}
		recoveryDuration := time.Duration(rule.RecoveryDurationSeconds) * time.Second
		if recoveryDuration == 0 {
			resolve(&decision, instance.State, evaluatedAt)
			return decision, nil
		}
		if instance.RecoveryStartedAt == nil {
			decision.Reason = DecisionRecoveryStarted
			decision.Lifecycle.RecoveryStartedAt = timePointer(evaluatedAt)
			return decision, nil
		}
		if elapsed(instance.RecoveryStartedAt, evaluatedAt) >= recoveryDuration {
			resolve(&decision, instance.State, evaluatedAt)
			return decision, nil
		}
		decision.Reason = DecisionRecoveryPending
		return decision, nil

	case domain.AlertStateResolved:
		if !breached {
			decision.Reason = DecisionHealthy
			return decision, nil
		}
		// The existing domain permits RESOLVED -> PENDING but deliberately does
		// not permit RESOLVED -> FIRING, including for zero-duration rules.
		startPending(&decision, instance.State, evaluatedAt)
		return decision, nil
	}

	return EvaluationDecision{}, fmt.Errorf("alert instance state %q is unsupported", instance.State)
}

func validateInput(rule domain.AlertRule, instance domain.AlertInstance, observation Observation, evaluatedAt time.Time) error {
	if err := domain.ValidateAlertRule(rule); err != nil {
		return fmt.Errorf("validate alert rule: %w", err)
	}
	if rule.ID < 1 || rule.Revision < 1 {
		return errors.New("alert rule id and revision must be positive")
	}
	if err := domain.ValidateAlertInstance(instance); err != nil {
		return fmt.Errorf("validate alert instance: %w", err)
	}
	if instance.ID < 1 || instance.Revision < 1 {
		return errors.New("alert instance id and revision must be positive")
	}
	if instance.RuleID != rule.ID || instance.ServerID != rule.ServerID {
		return errors.New("alert instance does not belong to the evaluated rule and server")
	}
	if evaluatedAt.IsZero() {
		return errors.New("evaluation time is required")
	}
	if instance.LastEvaluatedAt != nil && evaluatedAt.Before(*instance.LastEvaluatedAt) {
		return errors.New("evaluation time cannot precede the instance's last evaluation time")
	}
	if len(strings.TrimSpace(observation.Identity)) > 200 {
		return errors.New("observation identity exceeds 200 characters")
	}

	switch observation.Status {
	case ObservationValid:
		if observation.DerivedAbsence != nil {
			return errors.New("real-source observation cannot contain derived absence evidence")
		}
		if strings.TrimSpace(observation.Identity) == "" {
			return errors.New("valid observation identity is required")
		}
		if observation.ObservedAt.IsZero() || observation.ExpiresAt.IsZero() || !observation.ExpiresAt.After(observation.ObservedAt) {
			return errors.New("valid observation requires an observation time and later expiry time")
		}
		if observation.ObservedAt.After(evaluatedAt) {
			return errors.New("observation time cannot be after evaluation time")
		}
		if domain.IsNumericAlertMetric(rule.Metric) {
			if observation.Value == nil || observation.Condition != nil {
				return errors.New("numeric alert metric requires a numeric observation only")
			}
			if math.IsNaN(*observation.Value) || math.IsInf(*observation.Value, 0) {
				return errors.New("numeric observation must be finite")
			}
		} else if domain.IsConditionAlertMetric(rule.Metric) {
			if observation.Condition == nil || observation.Value != nil {
				return errors.New("condition alert metric requires a condition observation only")
			}
		}
	case ObservationMissing, ObservationInvalid:
		if observation.DerivedAbsence != nil {
			return errors.New("missing or invalid observation cannot contain derived absence evidence")
		}
		if observation.Value != nil || observation.Condition != nil {
			return errors.New("missing or invalid observation cannot contain a value")
		}
		if !observation.ExpiresAt.IsZero() {
			return errors.New("missing or invalid observation cannot have an expiry time")
		}
	case ObservationVerifiedAbsence:
		if observation.DerivedAbsence == nil {
			return errors.New("verified absence observation requires derived evidence")
		}
		if rule.Metric != domain.AlertMetricNoMonitoringData {
			return errors.New("derived absence is supported only for no_monitoring_data")
		}
		if err := ValidateDerivedAbsenceEvidence(*observation.DerivedAbsence); err != nil {
			return err
		}
		if observation.DerivedAbsence.ServerID != rule.ServerID || observation.DerivedAbsence.ServerID != instance.ServerID {
			return errors.New("derived absence server does not match the rule and instance")
		}
		if !observation.DerivedAbsence.EvaluatedAt.Equal(evaluatedAt) {
			return errors.New("derived absence evaluation time does not match evaluator time")
		}
		if observation.Identity != "" || !observation.ObservedAt.IsZero() || !observation.ExpiresAt.IsZero() ||
			observation.Value != nil || observation.Condition != nil {
			return errors.New("derived absence cannot contain real-source observation fields")
		}
	default:
		return fmt.Errorf("observation status %q is invalid", observation.Status)
	}
	return nil
}

func observationBreaches(rule domain.AlertRule, observation Observation) bool {
	if domain.IsConditionAlertMetric(rule.Metric) {
		return *observation.Condition
	}
	value, threshold := *observation.Value, *rule.Threshold
	switch *rule.Operator {
	case domain.AlertOperatorGreaterThan:
		return value > threshold
	case domain.AlertOperatorGreaterThanOrEqual:
		return value >= threshold
	case domain.AlertOperatorLessThan:
		return value < threshold
	case domain.AlertOperatorLessThanOrEqual:
		return value <= threshold
	case domain.AlertOperatorEqual:
		return value == threshold
	default:
		return false
	}
}

func observationRecovers(rule domain.AlertRule, observation Observation, breached bool) bool {
	if domain.IsConditionAlertMetric(rule.Metric) || rule.RecoveryThreshold == nil {
		return !breached
	}
	value := *observation.Value
	switch *rule.Operator {
	case domain.AlertOperatorGreaterThan, domain.AlertOperatorGreaterThanOrEqual:
		return value <= *rule.RecoveryThreshold
	case domain.AlertOperatorLessThan, domain.AlertOperatorLessThanOrEqual:
		return value >= *rule.RecoveryThreshold
	default:
		return !breached
	}
}

func lifecycleFromInstance(instance domain.AlertInstance) LifecycleTimestamps {
	return LifecycleTimestamps{
		FirstBreachAt:     cloneTime(instance.FirstBreachAt),
		FiringAt:          cloneTime(instance.FiringAt),
		RecoveryStartedAt: cloneTime(instance.RecoveryStartedAt),
		ResolvedAt:        cloneTime(instance.ResolvedAt),
	}
}

func pauseUnknownTimers(decision *EvaluationDecision, instance domain.AlertInstance, evaluatedAt time.Time) {
	if instance.State == domain.AlertStatePending && decision.Lifecycle.FirstBreachAt != nil {
		if instance.LastEvaluatedAt == nil || !evaluatedAt.After(*instance.LastEvaluatedAt) {
			decision.Lifecycle.FirstBreachAt = timePointer(evaluatedAt)
		} else {
			paused := decision.Lifecycle.FirstBreachAt.Add(evaluatedAt.Sub(*instance.LastEvaluatedAt))
			if paused.After(evaluatedAt) {
				paused = evaluatedAt
			}
			decision.Lifecycle.FirstBreachAt = &paused
		}
	}
	if instance.State == domain.AlertStateFiring {
		decision.Lifecycle.RecoveryStartedAt = nil
	}
}

func startPending(decision *EvaluationDecision, from domain.AlertState, evaluatedAt time.Time) {
	decision.NextState = domain.AlertStatePending
	decision.Reason = DecisionBreachPending
	decision.Lifecycle.FirstBreachAt = timePointer(evaluatedAt)
	decision.Lifecycle.RecoveryStartedAt = nil
	decision.Transition = transition(domain.AlertEventPendingStarted, from, decision.NextState)
}

func resolve(decision *EvaluationDecision, from domain.AlertState, evaluatedAt time.Time) {
	decision.NextState = domain.AlertStateResolved
	decision.Reason = DecisionResolved
	decision.Lifecycle.ResolvedAt = timePointer(evaluatedAt)
	decision.Lifecycle.RecoveryStartedAt = nil
	decision.Transition = transition(domain.AlertEventResolved, from, decision.NextState)
}

func transition(eventType domain.AlertEventType, from, to domain.AlertState) *TransitionIntent {
	return &TransitionIntent{Type: eventType, FromState: from, ToState: to}
}

func elapsed(start *time.Time, end time.Time) time.Duration {
	if start == nil || end.Before(*start) {
		return 0
	}
	return end.Sub(*start)
}

func timePointer(value time.Time) *time.Time {
	copyOf := value
	return &copyOf
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	return timePointer(*value)
}

func cloneFloat(value *float64) *float64 {
	if value == nil {
		return nil
	}
	copyOf := *value
	return &copyOf
}
