package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	alertcore "github.com/infraforge/infraforge/internal/alerts"
	"github.com/infraforge/infraforge/internal/domain"
)

type persistentTransitionFixture struct {
	Repository *Store
	Rule       domain.AlertRule
	Instance   domain.AlertInstance
	Sample     domain.MetricSample
	Request    alertcore.TransitionRequest
}

func TestPersistentAlertTransitions(t *testing.T) {
	tests := []struct {
		name      string
		from      domain.AlertState
		to        domain.AlertState
		eventType domain.AlertEventType
	}{
		{"OK to PENDING", domain.AlertStateOK, domain.AlertStatePending, domain.AlertEventPendingStarted},
		{"OK to FIRING", domain.AlertStateOK, domain.AlertStateFiring, domain.AlertEventFiringStarted},
		{"PENDING to FIRING", domain.AlertStatePending, domain.AlertStateFiring, domain.AlertEventFiringStarted},
		{"PENDING to OK", domain.AlertStatePending, domain.AlertStateOK, domain.AlertEventPendingCleared},
		{"FIRING to RESOLVED", domain.AlertStateFiring, domain.AlertStateResolved, domain.AlertEventResolved},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPersistentTransitionFixture(t, test.name, test.from, test.to, test.eventType)
			defer fixture.Repository.Close()
			service := alertcore.NewTransitionService(fixture.Repository)

			result, err := service.Apply(context.Background(), fixture.Request)
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != alertcore.TransitionApplied || result.Event == nil {
				t.Fatalf("result = %+v", result)
			}
			if result.Instance.State != test.to || result.Instance.Revision != fixture.Instance.Revision+1 {
				t.Fatalf("updated instance = %+v", result.Instance)
			}
			if result.Instance.LastEvaluatedSampleID == nil ||
				*result.Instance.LastEvaluatedSampleID != fixture.Sample.ID ||
				result.Instance.LastEvaluatedAt == nil ||
				!result.Instance.LastEvaluatedAt.Equal(fixture.Request.Decision.EvaluatedAt) {
				t.Fatalf("evaluation cursor = %+v", result.Instance)
			}
			if result.Instance.LastObservation == nil ||
				result.Instance.LastObservation.Source != domain.AlertObservationMetricsSample ||
				result.Instance.LastObservation.SourceID != fixture.Sample.ID ||
				!result.Instance.LastObservation.SourceAt.Equal(fixture.Sample.Timestamp) {
				t.Fatalf("observation watermark = %+v", result.Instance.LastObservation)
			}
			if result.Event.Type != test.eventType || result.Event.FromState == nil ||
				*result.Event.FromState != test.from || result.Event.ToState != test.to ||
				result.Event.RuleRevision != fixture.Rule.Revision ||
				result.Event.Metric != fixture.Rule.Metric || result.Event.Threshold == nil ||
				*result.Event.Threshold != *fixture.Rule.Threshold {
				t.Fatalf("transition event = %+v", result.Event)
			}
			if countTransitionEvents(t, fixture.Repository) != 1 {
				t.Fatal("transition did not create exactly one event")
			}
			assertAlertTestDatabaseHealthy(t, fixture.Repository)
		})
	}
}

func TestAlertTransitionNoOpDoesNotChangeInstance(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "no-op", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	prepared, err := fixture.Repository.UpdateAlertInstanceEvaluationCursor(
		context.Background(), fixture.Instance.ID, fixture.Instance.Revision,
		nil, &fixture.Request.Decision.EvaluatedAt, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	fixture.Instance = prepared
	fixture.Request.Decision.NextState = domain.AlertStateOK
	fixture.Request.Decision.Transition = nil
	fixture.Request.Decision.Lifecycle = alertcore.LifecycleTimestamps{}
	fixture.Request.Decision.ExpectedInstanceRevision = prepared.Revision
	fixture.Request.SampleID = nil
	fixture.Request.Observation = nil
	fixture.Request.Decision.ObservationStatus = alertcore.ObservationMissing
	fixture.Request.Decision.ObservationIdentity = ""
	fixture.Request.Decision.ObservationTimestamp = time.Time{}
	fixture.Request.Decision.ObservedValue = nil
	updatedAt := prepared.UpdatedAt

	result, err := alertcore.NewTransitionService(fixture.Repository).Apply(context.Background(), fixture.Request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != alertcore.TransitionNoOp || result.Instance.Revision != fixture.Instance.Revision ||
		result.Instance.State != fixture.Instance.State || !result.Instance.UpdatedAt.Equal(updatedAt) ||
		countTransitionEvents(t, fixture.Repository) != 0 {
		t.Fatalf("no-op result = %+v", result)
	}
}

func TestAlertPersistenceOnlyCheckpointLifecycleAndCursor(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "checkpoint-lifecycle", domain.AlertStateFiring,
		domain.AlertStateResolved, domain.AlertEventResolved)
	defer fixture.Repository.Close()
	service := alertcore.NewTransitionService(fixture.Repository)
	now := fixture.Request.Decision.EvaluatedAt
	recoveryStarted := now.Add(-time.Minute)

	start := checkpointRequest(fixture, now, fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
	start.Decision.Lifecycle.RecoveryStartedAt = &recoveryStarted
	started, err := service.Apply(context.Background(), start)
	if err != nil {
		t.Fatal(err)
	}
	assertCheckpointResult(t, fixture.Repository, started, fixture.Instance.Revision+1)
	if started.Instance.RecoveryStartedAt == nil || !started.Instance.RecoveryStartedAt.Equal(recoveryStarted) {
		t.Fatalf("recovery start was not persisted: %+v", started.Instance)
	}
	if _, err := service.Apply(context.Background(), start); !errors.Is(err, ErrConflict) {
		t.Fatalf("identical stale checkpoint error = %v", err)
	}
	if countTransitionEvents(t, fixture.Repository) != 0 {
		t.Fatal("identical stale checkpoint created an event")
	}

	pendingObserved := 70.0
	pending := start
	pending.Decision.ExpectedInstanceRevision = started.Instance.Revision
	pending.Decision.EvaluatedAt = now.Add(time.Second)
	pending.Decision.ObservedValue = &pendingObserved
	pending.Decision.Lifecycle.RecoveryStartedAt = &recoveryStarted
	pendingResult, err := service.Apply(context.Background(), pending)
	if err != nil {
		t.Fatal(err)
	}
	assertCheckpointResult(t, fixture.Repository, pendingResult, started.Instance.Revision+1)
	if pendingResult.Instance.RecoveryStartedAt == nil ||
		!pendingResult.Instance.RecoveryStartedAt.Equal(recoveryStarted) ||
		pendingResult.Instance.LastObservedValue == nil || *pendingResult.Instance.LastObservedValue != pendingObserved {
		t.Fatalf("pending recovery checkpoint = %+v", pendingResult.Instance)
	}

	clear := pending
	clear.Decision.ExpectedInstanceRevision = pendingResult.Instance.Revision
	clear.Decision.EvaluatedAt = now.Add(2 * time.Second)
	clear.Decision.Lifecycle.RecoveryStartedAt = nil
	cleared, err := service.Apply(context.Background(), clear)
	if err != nil {
		t.Fatal(err)
	}
	assertCheckpointResult(t, fixture.Repository, cleared, pendingResult.Instance.Revision+1)
	if cleared.Instance.RecoveryStartedAt != nil || cleared.Instance.State != domain.AlertStateFiring {
		t.Fatalf("recovery evidence was not cleared: %+v", cleared.Instance)
	}
}

func TestAlertPersistenceOnlyCheckpointMovesPendingBreachAndCursor(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "checkpoint-pending", domain.AlertStatePending,
		domain.AlertStateFiring, domain.AlertEventFiringStarted)
	defer fixture.Repository.Close()
	moved := fixture.Request.Decision.EvaluatedAt.Add(-2 * time.Minute)
	observed := 88.0
	request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
		fixture.Request.SampleID, &observed)
	request.Decision.Lifecycle.FirstBreachAt = &moved

	result, err := fixture.Repository.ApplyAlertTransition(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	assertCheckpointResult(t, fixture.Repository, result, fixture.Instance.Revision+1)
	if result.Instance.State != domain.AlertStatePending || result.Instance.FirstBreachAt == nil ||
		!result.Instance.FirstBreachAt.Equal(moved) || result.Instance.LastEvaluatedSampleID == nil ||
		*result.Instance.LastEvaluatedSampleID != fixture.Sample.ID ||
		result.Instance.LastObservedValue == nil || *result.Instance.LastObservedValue != observed {
		t.Fatalf("pending checkpoint = %+v", result.Instance)
	}
}

func TestAlertPersistenceOnlyCheckpointValidationAndRollback(t *testing.T) {
	t.Run("stale instance revision", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-stale-instance", domain.AlertStateFiring,
			domain.AlertStateResolved, domain.AlertEventResolved)
		defer fixture.Repository.Close()
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
		request.Decision.ExpectedInstanceRevision++
		request.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(request.Decision.EvaluatedAt)
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); !errors.Is(err, ErrConflict) {
			t.Fatalf("stale instance checkpoint error = %v", err)
		}
		assertTransitionUnchanged(t, fixture)
	})

	t.Run("stale rule revision", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-stale-rule", domain.AlertStateFiring,
			domain.AlertStateResolved, domain.AlertEventResolved)
		defer fixture.Repository.Close()
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
		request.Decision.ExpectedRuleRevision++
		request.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(request.Decision.EvaluatedAt)
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); !errors.Is(err, ErrConflict) {
			t.Fatalf("stale rule checkpoint error = %v", err)
		}
		assertTransitionUnchanged(t, fixture)
	})

	t.Run("rule and instance mismatch", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-rule-mismatch", domain.AlertStateFiring,
			domain.AlertStateResolved, domain.AlertEventResolved)
		defer fixture.Repository.Close()
		otherServer := createAlertTestServer(t, fixture.Repository, "checkpoint-rule-mismatch-other")
		otherRule, err := fixture.Repository.CreateAlertRuleDefinition(context.Background(), alertTestRule(otherServer.ID))
		if err != nil {
			t.Fatal(err)
		}
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
		request.RuleID = otherRule.ID
		request.Decision.ExpectedRuleRevision = otherRule.Revision
		request.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(request.Decision.EvaluatedAt)
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); err == nil {
			t.Fatal("mismatched rule and instance were accepted")
		}
		assertTransitionUnchanged(t, fixture)
	})

	t.Run("deleted rule", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-deleted-rule", domain.AlertStateFiring,
			domain.AlertStateResolved, domain.AlertEventResolved)
		defer fixture.Repository.Close()
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
		request.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(request.Decision.EvaluatedAt)
		if _, err := fixture.Repository.db.Exec(`DELETE FROM alert_rule_definitions WHERE id=?`, fixture.Rule.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); !errors.Is(err, ErrAlertRuleNotFound) {
			t.Fatalf("deleted rule checkpoint error = %v", err)
		}
		if countTransitionEvents(t, fixture.Repository) != 0 {
			t.Fatal("deleted rule checkpoint created an event")
		}
		assertAlertTestDatabaseHealthy(t, fixture.Repository)
	})

	t.Run("sample belongs to another server", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-cross-sample", domain.AlertStateOK,
			domain.AlertStatePending, domain.AlertEventPendingStarted)
		defer fixture.Repository.Close()
		other := createAlertTestServer(t, fixture.Repository, "checkpoint-cross-sample-other")
		sample := insertTransitionSample(t, fixture.Repository, other.ID,
			fixture.Request.Decision.EvaluatedAt.Add(-time.Second))
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt, &sample.ID, floatPointerForStore(10))
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); err == nil {
			t.Fatal("cross-server sample was accepted")
		}
		assertTransitionUnchanged(t, fixture)
	})

	t.Run("missing sample", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-missing-sample", domain.AlertStateOK,
			domain.AlertStatePending, domain.AlertEventPendingStarted)
		defer fixture.Repository.Close()
		missing := int64(999999)
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt, &missing, floatPointerForStore(10))
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); err == nil {
			t.Fatal("missing sample was accepted")
		}
		assertTransitionUnchanged(t, fixture)
	})

	t.Run("deleted sample", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-deleted-sample", domain.AlertStateOK,
			domain.AlertStatePending, domain.AlertEventPendingStarted)
		defer fixture.Repository.Close()
		deleted := insertTransitionSample(t, fixture.Repository, fixture.Instance.ServerID,
			fixture.Request.Decision.EvaluatedAt.Add(-time.Second))
		if _, err := fixture.Repository.db.Exec(`DELETE FROM metrics_samples WHERE id=?`, deleted.ID); err != nil {
			t.Fatal(err)
		}
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			&deleted.ID, floatPointerForStore(10))
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); err == nil {
			t.Fatal("deleted sample was accepted")
		}
		assertTransitionUnchanged(t, fixture)
	})

	t.Run("forced update failure", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-update-failure", domain.AlertStateFiring,
			domain.AlertStateResolved, domain.AlertEventResolved)
		defer fixture.Repository.Close()
		if _, err := fixture.Repository.db.Exec(`
			CREATE TRIGGER fail_alert_checkpoint_update
			BEFORE UPDATE OF recovery_started_at ON alert_instances
			BEGIN
				SELECT RAISE(ABORT, 'forced checkpoint update failure');
			END;`); err != nil {
			t.Fatal(err)
		}
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
		request.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(request.Decision.EvaluatedAt)
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); err == nil {
			t.Fatal("forced checkpoint failure was ignored")
		}
		assertTransitionUnchanged(t, fixture)
	})

	t.Run("cancelled context", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-cancel", domain.AlertStateFiring,
			domain.AlertStateResolved, domain.AlertEventResolved)
		defer fixture.Repository.Close()
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
		request.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(request.Decision.EvaluatedAt)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := fixture.Repository.ApplyAlertTransition(ctx, request); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled checkpoint error = %v", err)
		}
		assertTransitionUnchanged(t, fixture)
	})

	t.Run("disabled rule", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "checkpoint-disabled", domain.AlertStateFiring,
			domain.AlertStateResolved, domain.AlertEventResolved)
		defer fixture.Repository.Close()
		disabled, err := fixture.Repository.DisableAlertRuleDefinition(
			context.Background(), fixture.Rule.ID, fixture.Rule.Revision)
		if err != nil {
			t.Fatal(err)
		}
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
		request.Decision.ExpectedRuleRevision = disabled.Revision
		request.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(request.Decision.EvaluatedAt)
		if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), request); !errors.Is(err, ErrConflict) {
			t.Fatalf("disabled rule checkpoint error = %v", err)
		}
		assertTransitionUnchanged(t, fixture)
	})
}

func TestConcurrentAlertCheckpointsApplyOnce(t *testing.T) {
	for iteration := 0; iteration < 10; iteration++ {
		fixture := newPersistentTransitionFixture(t, fmt.Sprintf("checkpoint-concurrent-%d", iteration),
			domain.AlertStateFiring, domain.AlertStateResolved, domain.AlertEventResolved)
		request := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt,
			fixture.Request.SampleID, fixture.Request.Decision.ObservedValue)
		request.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(request.Decision.EvaluatedAt)
		start := make(chan struct{})
		errorsOut := make(chan error, 2)
		var wait sync.WaitGroup
		for range 2 {
			wait.Add(1)
			go func() {
				defer wait.Done()
				<-start
				_, err := fixture.Repository.ApplyAlertTransition(context.Background(), request)
				errorsOut <- err
			}()
		}
		close(start)
		wait.Wait()
		close(errorsOut)
		succeeded, conflicted := 0, 0
		for err := range errorsOut {
			switch {
			case err == nil:
				succeeded++
			case errors.Is(err, ErrConflict):
				conflicted++
			default:
				fixture.Repository.Close()
				t.Fatalf("iteration %d checkpoint error = %v", iteration, err)
			}
		}
		if succeeded != 1 || conflicted != 1 || countTransitionEvents(t, fixture.Repository) != 0 {
			fixture.Repository.Close()
			t.Fatalf("iteration %d: succeeded=%d conflicted=%d events=%d",
				iteration, succeeded, conflicted, countTransitionEvents(t, fixture.Repository))
		}
		loaded, err := fixture.Repository.GetAlertInstance(context.Background(), fixture.Instance.ID)
		if err != nil || loaded.Revision != fixture.Instance.Revision+1 || loaded.RecoveryStartedAt == nil {
			fixture.Repository.Close()
			t.Fatalf("iteration %d final instance = %+v, %v", iteration, loaded, err)
		}
		fixture.Repository.Close()
	}
}

func TestEvaluatorCheckpointThenRecoveryTransition(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "evaluator-checkpoint-resolve", domain.AlertStateFiring,
		domain.AlertStateResolved, domain.AlertEventResolved)
	defer fixture.Repository.Close()
	service := alertcore.NewTransitionService(fixture.Repository)
	now := fixture.Request.Decision.EvaluatedAt
	recovering := 70.0
	observation := alertcore.Observation{
		Status: alertcore.ObservationValid, Identity: fmt.Sprintf("metrics_sample:%d", fixture.Sample.ID),
		ObservedAt: fixture.Sample.Timestamp, ExpiresAt: now.Add(10 * time.Minute), Value: &recovering,
	}

	decision, err := alertcore.Evaluate(fixture.Rule, fixture.Instance, observation, now)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := service.Apply(context.Background(), alertcore.TransitionRequest{
		RuleID: fixture.Rule.ID, InstanceID: fixture.Instance.ID, SampleID: &fixture.Sample.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: fixture.Sample.ID, SourceTimestamp: fixture.Sample.Timestamp},
		Decision:    decision,
	})
	if err != nil {
		t.Fatal(err)
	}
	if checkpoint.Status != alertcore.TransitionCheckpointApplied ||
		checkpoint.Instance.RecoveryStartedAt == nil || countTransitionEvents(t, fixture.Repository) != 0 {
		t.Fatalf("recovery checkpoint = %+v", checkpoint)
	}

	boundary := now.Add(time.Duration(fixture.Rule.RecoveryDurationSeconds) * time.Second)
	decision, err = alertcore.Evaluate(fixture.Rule, checkpoint.Instance, observation, boundary)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := service.Apply(context.Background(), alertcore.TransitionRequest{
		RuleID: fixture.Rule.ID, InstanceID: fixture.Instance.ID, SampleID: &fixture.Sample.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: fixture.Sample.ID, SourceTimestamp: fixture.Sample.Timestamp},
		Decision:    decision,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Status != alertcore.TransitionApplied || resolved.Instance.State != domain.AlertStateResolved ||
		resolved.Event == nil || resolved.Event.Type != domain.AlertEventResolved ||
		countTransitionEvents(t, fixture.Repository) != 1 {
		t.Fatalf("resolved result = %+v", resolved)
	}
}

func TestUnknownObservationLifecycleCheckpointsSurviveReload(t *testing.T) {
	t.Run("pending timer is paused", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "unknown-pending", domain.AlertStatePending,
			domain.AlertStateFiring, domain.AlertEventFiringStarted)
		defer fixture.Repository.Close()
		lastEvaluated := fixture.Request.Decision.EvaluatedAt.Add(-30 * time.Second)
		prepared, err := fixture.Repository.UpdateAlertInstanceEvaluationCursor(context.Background(),
			fixture.Instance.ID, fixture.Instance.Revision, nil, &lastEvaluated, nil)
		if err != nil {
			t.Fatal(err)
		}
		decision, err := alertcore.Evaluate(fixture.Rule, prepared,
			alertcore.Observation{Status: alertcore.ObservationMissing}, fixture.Request.Decision.EvaluatedAt)
		if err != nil {
			t.Fatal(err)
		}
		result, err := fixture.Repository.ApplyAlertTransition(context.Background(), alertcore.TransitionRequest{
			RuleID: fixture.Rule.ID, InstanceID: prepared.ID, Decision: decision,
		})
		if err != nil {
			t.Fatal(err)
		}
		reloaded, err := fixture.Repository.GetAlertInstance(context.Background(), prepared.ID)
		if err != nil || result.Status != alertcore.TransitionCheckpointApplied ||
			reloaded.FirstBreachAt == nil || prepared.FirstBreachAt == nil ||
			!reloaded.FirstBreachAt.Equal(prepared.FirstBreachAt.Add(30*time.Second)) {
			t.Fatalf("paused pending instance = %+v, result=%+v, err=%v", reloaded, result, err)
		}
	})

	t.Run("firing recovery evidence is cleared", func(t *testing.T) {
		fixture := newPersistentTransitionFixture(t, "unknown-firing", domain.AlertStateFiring,
			domain.AlertStateResolved, domain.AlertEventResolved)
		defer fixture.Repository.Close()
		now := fixture.Request.Decision.EvaluatedAt
		start := checkpointRequest(fixture, now, fixture.Request.SampleID, floatPointerForStore(70))
		start.Decision.Lifecycle.RecoveryStartedAt = timePointerForStore(now)
		started, err := fixture.Repository.ApplyAlertTransition(context.Background(), start)
		if err != nil {
			t.Fatal(err)
		}
		decision, err := alertcore.Evaluate(fixture.Rule, started.Instance,
			alertcore.Observation{Status: alertcore.ObservationInvalid}, now.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		cleared, err := fixture.Repository.ApplyAlertTransition(context.Background(), alertcore.TransitionRequest{
			RuleID: fixture.Rule.ID, InstanceID: fixture.Instance.ID, Decision: decision,
		})
		if err != nil {
			t.Fatal(err)
		}
		reloaded, err := fixture.Repository.GetAlertInstance(context.Background(), fixture.Instance.ID)
		if err != nil || cleared.Status != alertcore.TransitionCheckpointApplied ||
			reloaded.RecoveryStartedAt != nil || reloaded.LastObservation == nil ||
			reloaded.LastObservation.SourceID != fixture.Sample.ID {
			t.Fatalf("cleared recovery instance = %+v, result=%+v, err=%v", reloaded, cleared, err)
		}
	})
}

func TestAlertTransitionRevisionConflictAndDuplicateRetry(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "duplicate", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	service := alertcore.NewTransitionService(fixture.Repository)
	if _, err := service.Apply(context.Background(), fixture.Request); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Apply(context.Background(), fixture.Request); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate retry error = %v, want ErrConflict", err)
	}
	if countTransitionEvents(t, fixture.Repository) != 1 {
		t.Fatal("duplicate retry created additional history")
	}
	loaded, err := fixture.Repository.GetAlertInstance(context.Background(), fixture.Instance.ID)
	if err != nil || loaded.Revision != fixture.Instance.Revision+1 {
		t.Fatalf("instance after duplicate = %+v, %v", loaded, err)
	}
}

func TestAlertTransitionRejectsStaleRuleRevision(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "stale-rule", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	fixture.Request.Decision.ExpectedRuleRevision++
	if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), fixture.Request); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale rule error = %v", err)
	}
	assertTransitionUnchanged(t, fixture)
}

func TestAlertTransitionRejectsPreviousStateMismatch(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "state-mismatch", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	fixture.Request.Decision.NextState = domain.AlertStateFiring
	fixture.Request.Decision.Lifecycle.FiringAt = timePointerForStore(fixture.Request.Decision.EvaluatedAt)
	fixture.Request.Decision.Transition = &alertcore.TransitionIntent{
		Type: domain.AlertEventFiringStarted, FromState: domain.AlertStatePending,
		ToState: domain.AlertStateFiring,
	}
	if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), fixture.Request); err == nil {
		t.Fatal("previous-state mismatch was accepted")
	}
	assertTransitionUnchanged(t, fixture)
}

func TestAlertTransitionInstanceUpdateFailureRollsBack(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "update-failure", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	if _, err := fixture.Repository.db.Exec(`
		CREATE TRIGGER fail_alert_instance_update
		BEFORE UPDATE OF state ON alert_instances
		BEGIN
			SELECT RAISE(ABORT, 'forced instance update failure');
		END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), fixture.Request); err == nil {
		t.Fatal("forced instance update failure was ignored")
	}
	assertTransitionUnchanged(t, fixture)
}

func TestAlertTransitionEventFailureRollsBackInstanceUpdate(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "event-failure", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	if _, err := fixture.Repository.db.Exec(`
		CREATE TRIGGER fail_alert_event_insert
		BEFORE INSERT ON alert_transition_events
		BEGIN
			SELECT RAISE(ABORT, 'forced event insertion failure');
		END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), fixture.Request); err == nil {
		t.Fatal("forced event insertion failure was ignored")
	}
	assertTransitionUnchanged(t, fixture)
}

func TestAlertTransitionEventKeyCollisionRollsBackInstanceUpdate(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "event-key-collision", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	intent := fixture.Request.Decision.Transition
	fromState := intent.FromState
	existing, err := fixture.Repository.AppendAlertEvent(context.Background(), domain.AlertEvent{
		EventKey: transitionEventKey(fixture.Request), InstanceID: &fixture.Instance.ID,
		RuleID: &fixture.Rule.ID, ServerID: &fixture.Rule.ServerID, Type: intent.Type,
		FromState: &fromState, ToState: intent.ToState, SampleID: &fixture.Sample.ID,
		ObservedValue: fixture.Request.Decision.ObservedValue, RuleRevision: fixture.Rule.Revision,
		Metric: fixture.Rule.Metric, Operator: fixture.Rule.Operator, Threshold: fixture.Rule.Threshold,
		RecoveryThreshold:       fixture.Rule.RecoveryThreshold,
		DurationSeconds:         fixture.Rule.DurationSeconds,
		RecoveryDurationSeconds: fixture.Rule.RecoveryDurationSeconds,
		Severity:                fixture.Rule.Severity, ActorType: "system",
		OccurredAt: fixture.Request.Decision.EvaluatedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), fixture.Request); err == nil {
		t.Fatal("duplicate transition event key was accepted")
	}
	loaded, err := fixture.Repository.GetAlertInstance(context.Background(), fixture.Instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.State != fixture.Instance.State || loaded.Revision != fixture.Instance.Revision ||
		countTransitionEvents(t, fixture.Repository) != 1 {
		t.Fatalf("event-key collision failed to roll back: instance=%+v events=%d",
			loaded, countTransitionEvents(t, fixture.Repository))
	}
	stored, err := fixture.Repository.getAlertTransitionEvent(context.Background(), existing.ID)
	if err != nil || stored.EventKey != existing.EventKey {
		t.Fatalf("existing event changed: %+v, %v", stored, err)
	}
	assertAlertTestDatabaseHealthy(t, fixture.Repository)
}

func TestConcurrentStaleAlertDecisionAppliesOnce(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "concurrent", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	service := alertcore.NewTransitionService(fixture.Repository)
	start := make(chan struct{})
	results := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_, err := service.Apply(context.Background(), fixture.Request)
			results <- err
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	succeeded, conflicted := 0, 0
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrConflict):
			conflicted++
		default:
			t.Fatalf("concurrent apply error = %v", err)
		}
	}
	if succeeded != 1 || conflicted != 1 || countTransitionEvents(t, fixture.Repository) != 1 {
		t.Fatalf("concurrent results succeeded=%d conflicted=%d events=%d",
			succeeded, conflicted, countTransitionEvents(t, fixture.Repository))
	}
}

func TestAlertTransitionEventSnapshotSurvivesRuleEdit(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "snapshot", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	result, err := fixture.Repository.ApplyAlertTransition(context.Background(), fixture.Request)
	if err != nil {
		t.Fatal(err)
	}
	originalThreshold := *fixture.Rule.Threshold
	newThreshold := 95.0
	fixture.Rule.Threshold = &newThreshold
	fixture.Rule.Severity = domain.AlertSeverityCritical
	if _, err := fixture.Repository.UpdateAlertRuleDefinition(context.Background(), fixture.Rule); err != nil {
		t.Fatal(err)
	}
	stored, err := fixture.Repository.getAlertTransitionEvent(context.Background(), result.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.RuleRevision != 1 || stored.Threshold == nil || *stored.Threshold != originalThreshold ||
		stored.Severity != domain.AlertSeverityWarning {
		t.Fatalf("event snapshot changed after rule edit: %+v", stored)
	}
}

func newPersistentTransitionFixture(
	t *testing.T,
	prefix string,
	from, to domain.AlertState,
	eventType domain.AlertEventType,
) persistentTransitionFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	server := createAlertTestServer(t, repository, "transition-"+sanitizeFixtureName(prefix))
	ruleInput := alertTestRule(server.ID)
	if from == domain.AlertStateOK && to == domain.AlertStateFiring {
		ruleInput.DurationSeconds = 0
	}
	rule, err := repository.CreateAlertRuleDefinition(ctx, ruleInput)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC)
	instanceInput := domain.AlertInstance{RuleID: rule.ID, ServerID: server.ID, State: from}
	if from == domain.AlertStatePending || from == domain.AlertStateFiring {
		instanceInput.FirstBreachAt = timePointerForStore(now.Add(-10 * time.Minute))
	}
	if from == domain.AlertStateFiring {
		instanceInput.FiringAt = timePointerForStore(now.Add(-5 * time.Minute))
	}
	instance, err := repository.CreateAlertInstance(ctx, instanceInput)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	sample := domain.MetricSample{
		ServerID: server.ID, Timestamp: now.Add(-time.Second), CPUUsage: 90, MemoryTotal: 1,
	}
	if err := repository.InsertMetricSample(ctx, sample); err != nil {
		repository.Close()
		t.Fatal(err)
	}
	if err := repository.db.QueryRowContext(ctx,
		`SELECT id FROM metrics_samples WHERE server_id=? ORDER BY id DESC LIMIT 1`, server.ID).
		Scan(&sample.ID); err != nil {
		repository.Close()
		t.Fatal(err)
	}
	observed := 90.0
	lifecycle := alertcore.LifecycleTimestamps{
		FirstBreachAt: instance.FirstBreachAt, FiringAt: instance.FiringAt,
		RecoveryStartedAt: instance.RecoveryStartedAt, ResolvedAt: instance.ResolvedAt,
	}
	switch {
	case to == domain.AlertStatePending:
		lifecycle.FirstBreachAt = timePointerForStore(now)
	case to == domain.AlertStateFiring:
		if lifecycle.FirstBreachAt == nil {
			lifecycle.FirstBreachAt = timePointerForStore(now)
		}
		lifecycle.FiringAt = timePointerForStore(now)
	case from == domain.AlertStatePending && to == domain.AlertStateOK:
		lifecycle.FirstBreachAt = nil
	case to == domain.AlertStateResolved:
		lifecycle.ResolvedAt = timePointerForStore(now)
		lifecycle.RecoveryStartedAt = nil
	}
	reason := alertcore.DecisionBreachPending
	if to == domain.AlertStateFiring {
		reason = alertcore.DecisionBreachFiring
	} else if to == domain.AlertStateOK {
		reason = alertcore.DecisionPendingCleared
	} else if to == domain.AlertStateResolved {
		reason = alertcore.DecisionResolved
	}
	request := alertcore.TransitionRequest{
		RuleID: rule.ID, InstanceID: instance.ID, SampleID: &sample.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: sample.ID, SourceTimestamp: sample.Timestamp},
		Decision: alertcore.EvaluationDecision{
			NextState: to, Reason: reason, ExpectedRuleRevision: rule.Revision,
			ExpectedInstanceRevision: instance.Revision, EvaluatedAt: now,
			ObservationStatus:    alertcore.ObservationValid,
			ObservationIdentity:  fmt.Sprintf("metrics_sample:%d", sample.ID),
			ObservationTimestamp: sample.Timestamp, ObservedValue: &observed,
			Lifecycle: lifecycle,
			Transition: &alertcore.TransitionIntent{
				Type: eventType, FromState: from, ToState: to,
			},
		},
	}
	return persistentTransitionFixture{
		Repository: repository, Rule: rule, Instance: instance, Sample: sample, Request: request,
	}
}

func assertTransitionUnchanged(t *testing.T, fixture persistentTransitionFixture) {
	t.Helper()
	loaded, err := fixture.Repository.GetAlertInstance(context.Background(), fixture.Instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.State != fixture.Instance.State || loaded.Revision != fixture.Instance.Revision ||
		!testWatermarksEqual(loaded.LastObservation, fixture.Instance.LastObservation) ||
		countTransitionEvents(t, fixture.Repository) != 0 {
		t.Fatalf("failed transition changed database: instance=%+v events=%d",
			loaded, countTransitionEvents(t, fixture.Repository))
	}
	assertAlertTestDatabaseHealthy(t, fixture.Repository)
}

func testWatermarksEqual(left, right *domain.AlertObservationWatermark) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Source == right.Source && left.SourceID == right.SourceID && left.SourceAt.Equal(right.SourceAt)
}

func countTransitionEvents(t *testing.T, repository *Store) int {
	t.Helper()
	var count int
	if err := repository.db.QueryRow(`SELECT COUNT(*) FROM alert_transition_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func checkpointRequest(
	fixture persistentTransitionFixture,
	evaluatedAt time.Time,
	sampleID *int64,
	observedValue *float64,
) alertcore.TransitionRequest {
	decision := alertcore.EvaluationDecision{
		NextState: fixture.Instance.State, Reason: alertcore.DecisionNoChange,
		ExpectedRuleRevision:     fixture.Rule.Revision,
		ExpectedInstanceRevision: fixture.Instance.Revision,
		EvaluatedAt:              evaluatedAt, ObservedValue: observedValue,
		Lifecycle: alertcore.LifecycleTimestamps{
			FirstBreachAt:     fixture.Instance.FirstBreachAt,
			FiringAt:          fixture.Instance.FiringAt,
			RecoveryStartedAt: fixture.Instance.RecoveryStartedAt,
			ResolvedAt:        fixture.Instance.ResolvedAt,
		},
	}
	if sampleID != nil {
		decision.ObservationStatus = alertcore.ObservationValid
		decision.ObservationIdentity = fmt.Sprintf("metrics_sample:%d", *sampleID)
		decision.ObservationTimestamp = fixture.Sample.Timestamp
	} else {
		decision.ObservationStatus = alertcore.ObservationMissing
	}
	request := alertcore.TransitionRequest{
		RuleID: fixture.Rule.ID, InstanceID: fixture.Instance.ID,
		SampleID: sampleID, Decision: decision,
	}
	if sampleID != nil {
		request.Observation = &alertcore.ObservationReference{
			Source: domain.AlertObservationMetricsSample, SourceID: *sampleID,
			SourceTimestamp: fixture.Sample.Timestamp,
		}
	}
	return request
}

func assertCheckpointResult(t *testing.T, repository *Store, result alertcore.TransitionResult, revision int64) {
	t.Helper()
	if result.Status != alertcore.TransitionCheckpointApplied || result.Event != nil ||
		result.Instance.Revision != revision || countTransitionEvents(t, repository) != 0 {
		t.Fatalf("checkpoint result = %+v, events=%d", result, countTransitionEvents(t, repository))
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func insertTransitionSample(t *testing.T, repository *Store, serverID int64, timestamp time.Time) domain.MetricSample {
	t.Helper()
	sample := domain.MetricSample{ServerID: serverID, Timestamp: timestamp, CPUUsage: 10, MemoryTotal: 1}
	if err := repository.InsertMetricSample(context.Background(), sample); err != nil {
		t.Fatal(err)
	}
	if err := repository.db.QueryRowContext(context.Background(),
		`SELECT id FROM metrics_samples WHERE server_id=? ORDER BY id DESC LIMIT 1`, serverID).
		Scan(&sample.ID); err != nil {
		t.Fatal(err)
	}
	return sample
}

func timePointerForStore(value time.Time) *time.Time {
	copyOf := value
	return &copyOf
}

func floatPointerForStore(value float64) *float64 {
	copyOf := value
	return &copyOf
}

func sanitizeFixtureName(value string) string {
	result := make([]rune, 0, len(value))
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' {
			result = append(result, character)
		} else {
			result = append(result, '-')
		}
	}
	return string(result)
}
