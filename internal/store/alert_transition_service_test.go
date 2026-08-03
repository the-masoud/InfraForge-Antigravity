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
	fixture.Request.Decision.NextState = domain.AlertStateOK
	fixture.Request.Decision.Transition = nil

	result, err := alertcore.NewTransitionService(fixture.Repository).Apply(context.Background(), fixture.Request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != alertcore.TransitionNoOp || result.Instance.Revision != fixture.Instance.Revision ||
		result.Instance.State != fixture.Instance.State || countTransitionEvents(t, fixture.Repository) != 0 {
		t.Fatalf("no-op result = %+v", result)
	}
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
	if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), fixture.Request); !errors.Is(err, ErrConflict) {
		t.Fatalf("previous-state mismatch error = %v, want ErrConflict", err)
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
		Decision: alertcore.EvaluationDecision{
			NextState: to, Reason: reason, ExpectedRuleRevision: rule.Revision,
			ExpectedInstanceRevision: instance.Revision, EvaluatedAt: now,
			ObservationStatus:    alertcore.ObservationValid,
			ObservationIdentity:  fmt.Sprintf("sample:%d", sample.ID),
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
		countTransitionEvents(t, fixture.Repository) != 0 {
		t.Fatalf("failed transition changed database: instance=%+v events=%d",
			loaded, countTransitionEvents(t, fixture.Repository))
	}
	assertAlertTestDatabaseHealthy(t, fixture.Repository)
}

func countTransitionEvents(t *testing.T, repository *Store) int {
	t.Helper()
	var count int
	if err := repository.db.QueryRow(`SELECT COUNT(*) FROM alert_transition_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func timePointerForStore(value time.Time) *time.Time {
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
