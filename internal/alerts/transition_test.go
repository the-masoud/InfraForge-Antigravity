package alerts

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type recordingTransitionRepository struct {
	request TransitionRequest
	result  TransitionResult
	err     error
}

func (r *recordingTransitionRepository) ApplyAlertTransition(_ context.Context, request TransitionRequest) (TransitionResult, error) {
	r.request = request
	return r.result, r.err
}

func TestTransitionServiceValidatesAndDelegates(t *testing.T) {
	repository := &recordingTransitionRepository{result: TransitionResult{Status: TransitionApplied}}
	service := NewTransitionService(repository)
	now := time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC)
	request := TransitionRequest{
		RuleID: 1, InstanceID: 2,
		Observation: &ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: 5, SourceTimestamp: now.Add(-time.Second)},
		Decision: EvaluationDecision{
			NextState: domain.AlertStatePending, ExpectedRuleRevision: 3,
			ExpectedInstanceRevision: 4, EvaluatedAt: now,
			ObservationStatus: ObservationValid, ObservationIdentity: "metrics_sample:5",
			ObservationTimestamp: now.Add(-time.Second),
			Transition: &TransitionIntent{
				Type: domain.AlertEventPendingStarted, FromState: domain.AlertStateOK,
				ToState: domain.AlertStatePending,
			},
		},
	}
	result, err := service.Apply(context.Background(), request)
	if err != nil || result.Status != TransitionApplied {
		t.Fatalf("Apply() = %+v, %v", result, err)
	}
	if repository.request.InstanceID != request.InstanceID {
		t.Fatalf("delegated request = %+v", repository.request)
	}
}

func TestTransitionServiceRejectsInvalidRequestBeforeRepository(t *testing.T) {
	repository := &recordingTransitionRepository{err: errors.New("must not be called")}
	service := NewTransitionService(repository)
	if _, err := service.Apply(context.Background(), TransitionRequest{}); err == nil {
		t.Fatal("invalid request was accepted")
	}
	if repository.request != (TransitionRequest{}) {
		t.Fatalf("invalid request reached repository: %+v", repository.request)
	}
}

func TestTransitionRequestSupportsOnlyPhaseTransitions(t *testing.T) {
	now := time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC)
	valid := []TransitionIntent{
		{Type: domain.AlertEventPendingStarted, FromState: domain.AlertStateOK, ToState: domain.AlertStatePending},
		{Type: domain.AlertEventFiringStarted, FromState: domain.AlertStateOK, ToState: domain.AlertStateFiring},
		{Type: domain.AlertEventFiringStarted, FromState: domain.AlertStatePending, ToState: domain.AlertStateFiring},
		{Type: domain.AlertEventPendingCleared, FromState: domain.AlertStatePending, ToState: domain.AlertStateOK},
		{Type: domain.AlertEventResolved, FromState: domain.AlertStateFiring, ToState: domain.AlertStateResolved},
	}
	for _, intent := range valid {
		request := validTransitionRequest(now, intent)
		if err := ValidateTransitionRequest(request); err != nil {
			t.Errorf("valid transition %+v: %v", intent, err)
		}
	}
	unsupported := TransitionIntent{
		Type: domain.AlertEventPendingStarted, FromState: domain.AlertStateResolved,
		ToState: domain.AlertStatePending,
	}
	if err := ValidateTransitionRequest(validTransitionRequest(now, unsupported)); err == nil {
		t.Fatal("RESOLVED -> PENDING was accepted outside this phase")
	}
}

func TestClassifyTransitionDecision(t *testing.T) {
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	sampleID := int64(9)
	observed := 42.0
	base := domain.AlertInstance{
		ID: 2, RuleID: 1, ServerID: 3, State: domain.AlertStateOK,
		LastEvaluatedSampleID: &sampleID, LastEvaluatedAt: timePointer(now),
		LastObservedValue: &observed,
		LastObservation:   &domain.AlertObservationWatermark{Source: domain.AlertObservationMetricsSample, SourceID: sampleID, SourceAt: now},
		Revision:          4,
	}
	request := TransitionRequest{
		RuleID: 1, InstanceID: 2, SampleID: &sampleID,
		Observation: &ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: sampleID, SourceTimestamp: now},
		Decision: EvaluationDecision{
			NextState: domain.AlertStateOK, ExpectedRuleRevision: 3,
			ExpectedInstanceRevision: 4, EvaluatedAt: now,
			ObservationStatus: ObservationValid, ObservationIdentity: "metrics_sample:9",
			ObservationTimestamp: now, ObservedValue: &observed,
		},
	}

	t.Run("true no-op", func(t *testing.T) {
		classification, _, err := ClassifyTransitionDecision(base, request)
		if err != nil || classification != DecisionTrueNoOp {
			t.Fatalf("classification = %q, %v", classification, err)
		}
	})

	t.Run("checkpoint", func(t *testing.T) {
		current := base
		current.State = domain.AlertStateFiring
		current.FirstBreachAt = timePointer(now.Add(-2 * time.Minute))
		current.FiringAt = timePointer(now.Add(-time.Minute))
		checkpoint := request
		checkpoint.Decision.NextState = domain.AlertStateFiring
		checkpoint.Decision.Lifecycle = LifecycleTimestamps{
			FirstBreachAt:     current.FirstBreachAt,
			FiringAt:          current.FiringAt,
			RecoveryStartedAt: timePointer(now),
		}
		classification, desired, err := ClassifyTransitionDecision(current, checkpoint)
		if err != nil || classification != DecisionCheckpoint || desired.RecoveryStartedAt == nil {
			t.Fatalf("classification = %q, desired=%+v, err=%v", classification, desired, err)
		}
	})

	t.Run("state transition", func(t *testing.T) {
		transitionRequest := request
		transitionRequest.Decision.NextState = domain.AlertStatePending
		transitionRequest.Decision.ObservationStatus = ObservationValid
		transitionRequest.Decision.ObservationIdentity = "metrics_sample:9"
		transitionRequest.Decision.ObservationTimestamp = now
		transitionRequest.Decision.Lifecycle.FirstBreachAt = timePointer(now)
		transitionRequest.Decision.Transition = &TransitionIntent{
			Type:      domain.AlertEventPendingStarted,
			FromState: domain.AlertStateOK,
			ToState:   domain.AlertStatePending,
		}
		classification, _, err := ClassifyTransitionDecision(base, transitionRequest)
		if err != nil || classification != DecisionStateTransition {
			t.Fatalf("classification = %q, %v", classification, err)
		}
	})

	t.Run("state change without event", func(t *testing.T) {
		invalid := request
		invalid.Decision.NextState = domain.AlertStatePending
		invalid.Decision.Lifecycle.FirstBreachAt = timePointer(now)
		if _, _, err := ClassifyTransitionDecision(base, invalid); err == nil {
			t.Fatal("state change without an event was accepted")
		}
	})

	t.Run("event with unchanged state", func(t *testing.T) {
		invalid := request
		invalid.Decision.ObservationStatus = ObservationValid
		invalid.Decision.ObservationIdentity = "metrics_sample:9"
		invalid.Decision.ObservationTimestamp = now
		invalid.Decision.Transition = &TransitionIntent{
			Type:      domain.AlertEventPendingStarted,
			FromState: domain.AlertStateOK,
			ToState:   domain.AlertStatePending,
		}
		invalid.Decision.NextState = domain.AlertStatePending
		invalid.Decision.Lifecycle.FirstBreachAt = timePointer(now)
		current := base
		current.State = domain.AlertStatePending
		current.FirstBreachAt = timePointer(now.Add(-time.Minute))
		if _, _, err := ClassifyTransitionDecision(current, invalid); err == nil {
			t.Fatal("event with unchanged state was accepted")
		}
	})

	t.Run("intent state mismatch", func(t *testing.T) {
		invalid := request
		invalid.Decision.ObservationStatus = ObservationValid
		invalid.Decision.ObservationIdentity = "metrics_sample:9"
		invalid.Decision.ObservationTimestamp = now
		invalid.Decision.NextState = domain.AlertStatePending
		invalid.Decision.Lifecycle.FirstBreachAt = timePointer(now)
		invalid.Decision.Transition = &TransitionIntent{
			Type:      domain.AlertEventPendingStarted,
			FromState: domain.AlertStateOK,
			ToState:   domain.AlertStatePending,
		}
		current := base
		current.State = domain.AlertStateResolved
		current.ResolvedAt = timePointer(now.Add(-time.Minute))
		if _, _, err := ClassifyTransitionDecision(current, invalid); err == nil {
			t.Fatal("mismatched intent states were accepted")
		}
	})

	t.Run("invalid lifecycle", func(t *testing.T) {
		current := base
		current.State = domain.AlertStateFiring
		current.FirstBreachAt = timePointer(now.Add(-2 * time.Minute))
		current.FiringAt = timePointer(now.Add(-time.Minute))
		invalid := request
		invalid.Decision.NextState = domain.AlertStateFiring
		invalid.Decision.Lifecycle.FirstBreachAt = current.FirstBreachAt
		if _, _, err := ClassifyTransitionDecision(current, invalid); err == nil {
			t.Fatal("FIRING checkpoint without firing_at was accepted")
		}
	})
}

func validTransitionRequest(now time.Time, intent TransitionIntent) TransitionRequest {
	sampleID := int64(1)
	return TransitionRequest{
		RuleID: 1, InstanceID: 2, SampleID: &sampleID,
		Observation: &ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: 1, SourceTimestamp: now.Add(-time.Second)},
		Decision: EvaluationDecision{
			NextState: intent.ToState, ExpectedRuleRevision: 1, ExpectedInstanceRevision: 1,
			EvaluatedAt: now, ObservationStatus: ObservationValid,
			ObservationIdentity: "metrics_sample:1", ObservationTimestamp: now.Add(-time.Second),
			Transition: &intent,
		},
	}
}

func TestTypedObservationReference(t *testing.T) {
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name      string
		reference ObservationReference
		identity  string
	}{
		{"metrics", ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: 12, SourceTimestamp: now}, "metrics_sample:12"},
		{"monitoring", ObservationReference{Source: domain.AlertObservationMonitoringHistory, SourceID: 34, SourceTimestamp: now}, "monitoring_history:34"},
	} {
		t.Run(test.name, func(t *testing.T) {
			identity, err := CanonicalObservationIdentity(test.reference)
			if err != nil || identity != test.identity {
				t.Fatalf("identity=%q err=%v", identity, err)
			}
		})
	}
	for _, invalid := range []ObservationReference{
		{Source: "free-form", SourceID: 1, SourceTimestamp: now},
		{Source: domain.AlertObservationMetricsSample, SourceTimestamp: now},
		{Source: domain.AlertObservationMetricsSample, SourceID: 1},
	} {
		if _, err := CanonicalObservationIdentity(invalid); err == nil {
			t.Fatalf("invalid reference accepted: %+v", invalid)
		}
	}

	intent := TransitionIntent{Type: domain.AlertEventPendingStarted, FromState: domain.AlertStateOK, ToState: domain.AlertStatePending}
	request := validTransitionRequest(now, intent)
	request.Decision.ObservationIdentity = "metrics_sample:999"
	if err := ValidateTransitionRequest(request); err == nil {
		t.Fatal("identity mismatch accepted")
	}
	request = validTransitionRequest(now, intent)
	request.Decision.ObservationTimestamp = now
	if err := ValidateTransitionRequest(request); err == nil {
		t.Fatal("timestamp mismatch accepted")
	}
}

func TestDerivedAbsenceTransitionRequestValidation(t *testing.T) {
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	evidence, err := NewDerivedAbsenceEvidence(3, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request := TransitionRequest{RuleID: 1, InstanceID: 2, DerivedAbsence: &evidence,
		Decision: EvaluationDecision{NextState: domain.AlertStateFiring, ExpectedRuleRevision: 1,
			ExpectedInstanceRevision: 1, EvaluatedAt: now, ObservationStatus: ObservationVerifiedAbsence,
			ObservationIdentity: evidence.Identity, Transition: &TransitionIntent{Type: domain.AlertEventFiringStarted,
				FromState: domain.AlertStateOK, ToState: domain.AlertStateFiring}}}
	if err := ValidateTransitionRequest(request); err != nil {
		t.Fatal(err)
	}

	mixed := request
	mixed.Observation = &ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: 1, SourceTimestamp: now}
	if err := ValidateTransitionRequest(mixed); err == nil {
		t.Fatal("mixed real and derived provenance accepted")
	}
	mixed = request
	sampleID := int64(1)
	mixed.SampleID = &sampleID
	if err := ValidateTransitionRequest(mixed); err == nil {
		t.Fatal("derived absence sample cursor accepted")
	}
	mismatch := request
	mismatch.Decision.ObservationIdentity += ":forged"
	if err := ValidateTransitionRequest(mismatch); err == nil {
		t.Fatal("derived absence identity mismatch accepted")
	}
}
