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
		Decision: EvaluationDecision{
			NextState: domain.AlertStatePending, ExpectedRuleRevision: 3,
			ExpectedInstanceRevision: 4, EvaluatedAt: now,
			ObservationStatus: ObservationValid, ObservationIdentity: "sample:5",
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

func validTransitionRequest(now time.Time, intent TransitionIntent) TransitionRequest {
	return TransitionRequest{
		RuleID: 1, InstanceID: 2,
		Decision: EvaluationDecision{
			NextState: intent.ToState, ExpectedRuleRevision: 1, ExpectedInstanceRevision: 1,
			EvaluatedAt: now, ObservationStatus: ObservationValid,
			ObservationIdentity: "sample:1", ObservationTimestamp: now.Add(-time.Second),
			Transition: &intent,
		},
	}
}
