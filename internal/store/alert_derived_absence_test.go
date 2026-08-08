package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	alertcore "github.com/infraforge/infraforge/internal/alerts"
	"github.com/infraforge/infraforge/internal/domain"
)

func TestDerivedAbsenceCutoffVerification(t *testing.T) {
	tests := []struct {
		name       string
		sampleTime func(time.Time) time.Time
		wantErr    bool
	}{
		{"no sample", nil, false},
		{"older than cutoff", func(cutoff time.Time) time.Time { return cutoff.Add(-time.Nanosecond) }, false},
		{"exactly at cutoff", func(cutoff time.Time) time.Time { return cutoff }, true},
		{"newer than cutoff", func(cutoff time.Time) time.Time { return cutoff.Add(time.Nanosecond) }, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newDerivedAbsenceFixture(t, "cutoff-"+test.name, 0, 0, domain.AlertStateOK)
			defer fixture.repository.Close()
			evidence := derivedEvidenceForTest(t, fixture.server.ID, fixture.now, 5*time.Minute)
			if test.sampleTime != nil {
				insertTransitionSample(t, fixture.repository, fixture.server.ID, test.sampleTime(evidence.Cutoff))
			}
			request := derivedAbsenceRequest(t, fixture, fixture.instance, evidence)
			result, err := fixture.repository.ApplyAlertTransition(context.Background(), request)
			if test.wantErr {
				if !errors.Is(err, ErrAbsenceNoLongerValid) {
					t.Fatalf("error = %v, want ErrAbsenceNoLongerValid", err)
				}
				assertDerivedAbsenceUnchanged(t, fixture)
				return
			}
			if err != nil || result.Status != alertcore.TransitionApplied || result.Instance.LastObservation != nil ||
				result.Instance.LastEvaluatedSampleID != nil {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestDerivedAbsenceOwnershipVerifiedInTransaction(t *testing.T) {
	fixture := newDerivedAbsenceFixture(t, "ownership", 0, 0, domain.AlertStateOK)
	defer fixture.repository.Close()
	otherServer := createAlertTestServer(t, fixture.repository, "derived-ownership-other")
	evidence := derivedEvidenceForTest(t, otherServer.ID, fixture.now, 5*time.Minute)
	otherRule := fixture.rule
	otherRule.ServerID = otherServer.ID
	otherInstance := fixture.instance
	otherInstance.ServerID = otherServer.ID
	decision, err := alertcore.Evaluate(otherRule, otherInstance,
		alertcore.Observation{Status: alertcore.ObservationVerifiedAbsence, DerivedAbsence: &evidence}, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fixture.repository.ApplyAlertTransition(context.Background(), alertcore.TransitionRequest{
		RuleID: fixture.rule.ID, InstanceID: fixture.instance.ID, DerivedAbsence: &evidence, Decision: decision,
	})
	if err == nil || !strings.Contains(err.Error(), "another server") {
		t.Fatalf("cross-server derived absence error=%v", err)
	}
	assertDerivedAbsenceUnchanged(t, fixture)
}

func TestRepeatedDerivedAbsenceCompletesFiringDuration(t *testing.T) {
	fixture := newDerivedAbsenceFixture(t, "duration", 60, 0, domain.AlertStateOK)
	defer fixture.repository.Close()
	ctx := context.Background()
	firstEvidence := derivedEvidenceForTest(t, fixture.server.ID, fixture.now, 5*time.Minute)
	first, err := fixture.repository.ApplyAlertTransition(ctx,
		derivedAbsenceRequest(t, fixture, fixture.instance, firstEvidence))
	if err != nil || first.Status != alertcore.TransitionApplied || first.Instance.State != domain.AlertStatePending ||
		first.Event == nil || first.Event.Type != domain.AlertEventPendingStarted {
		t.Fatalf("first=%+v err=%v", first, err)
	}

	midpoint := fixture.now.Add(30 * time.Second)
	midEvidence := firstEvidence
	midEvidence.EvaluatedAt = midpoint
	mid, err := fixture.repository.ApplyAlertTransition(ctx,
		derivedAbsenceRequest(t, fixture, first.Instance, midEvidence))
	if err != nil || mid.Status != alertcore.TransitionCheckpointApplied || mid.Instance.State != domain.AlertStatePending ||
		countTransitionEvents(t, fixture.repository) != 1 {
		t.Fatalf("mid=%+v err=%v", mid, err)
	}

	boundary := fixture.now.Add(time.Minute)
	secondEvidence := firstEvidence
	secondEvidence.EvaluatedAt = boundary
	second, err := fixture.repository.ApplyAlertTransition(ctx,
		derivedAbsenceRequest(t, fixture, mid.Instance, secondEvidence))
	if err != nil || second.Status != alertcore.TransitionApplied || second.Instance.State != domain.AlertStateFiring ||
		second.Event == nil || second.Event.Type != domain.AlertEventFiringStarted || countTransitionEvents(t, fixture.repository) != 2 {
		t.Fatalf("second=%+v err=%v events=%d", second, err, countTransitionEvents(t, fixture.repository))
	}
	if second.Instance.LastObservation != nil || second.Instance.LastEvaluatedSampleID != nil {
		t.Fatalf("derived absence fabricated real-source state: %+v", second.Instance)
	}

	laterEvidence := derivedEvidenceForTest(t, fixture.server.ID, boundary.Add(time.Minute), 5*time.Minute)
	if laterEvidence.Identity == firstEvidence.Identity {
		t.Fatal("a newer cutoff did not create a distinct absence identity")
	}
	later, err := fixture.repository.ApplyAlertTransition(ctx,
		derivedAbsenceRequest(t, fixture, second.Instance, laterEvidence))
	if err != nil || later.Status != alertcore.TransitionCheckpointApplied ||
		later.Instance.State != domain.AlertStateFiring || countTransitionEvents(t, fixture.repository) != 2 {
		t.Fatalf("later=%+v err=%v events=%d", later, err, countTransitionEvents(t, fixture.repository))
	}
	assertAlertTestDatabaseHealthy(t, fixture.repository)
}

func TestDerivedAbsenceDuplicateRetryAndWatermarkPreservation(t *testing.T) {
	fixture := newDerivedAbsenceFixture(t, "identity-watermark", 0, 0, domain.AlertStateOK)
	defer fixture.repository.Close()
	ctx := context.Background()
	oldSample := insertTransitionSample(t, fixture.repository, fixture.server.ID, fixture.now.Add(-10*time.Minute))
	conditionFalse := false
	oldEvaluation := oldSample.Timestamp.Add(time.Minute)
	oldObservation := alertcore.Observation{Status: alertcore.ObservationValid,
		Identity: fmt.Sprintf("metrics_sample:%d", oldSample.ID), ObservedAt: oldSample.Timestamp,
		ExpiresAt: oldSample.Timestamp.Add(5 * time.Minute), Condition: &conditionFalse}
	decision, err := alertcore.Evaluate(fixture.rule, fixture.instance, oldObservation, oldEvaluation)
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := fixture.repository.ApplyAlertTransition(ctx, alertcore.TransitionRequest{
		RuleID: fixture.rule.ID, InstanceID: fixture.instance.ID, SampleID: &oldSample.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample,
			SourceID: oldSample.ID, SourceTimestamp: oldSample.Timestamp}, Decision: decision})
	if err != nil {
		t.Fatal(err)
	}
	assertWatermark(t, seeded.Instance, domain.AlertObservationMetricsSample, oldSample.ID, oldSample.Timestamp)

	evidence := derivedEvidenceForTest(t, fixture.server.ID, fixture.now, 5*time.Minute)
	request := derivedAbsenceRequest(t, fixture, seeded.Instance, evidence)
	fired, err := fixture.repository.ApplyAlertTransition(ctx, request)
	if err != nil || fired.Status != alertcore.TransitionApplied || fired.Event == nil {
		t.Fatalf("fired=%+v err=%v", fired, err)
	}
	assertWatermark(t, fired.Instance, domain.AlertObservationMetricsSample, oldSample.ID, oldSample.Timestamp)
	if fired.Instance.LastEvaluatedSampleID != nil {
		t.Fatalf("derived absence retained a fabricated sample cursor: %+v", fired.Instance)
	}
	if _, err := fixture.repository.ApplyAlertTransition(ctx, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate stale absence error=%v", err)
	}
	if countTransitionEvents(t, fixture.repository) != 1 {
		t.Fatal("duplicate absence created another event")
	}
}

func TestDerivedAbsenceTrueNoOpAndRollback(t *testing.T) {
	t.Run("true no-op", func(t *testing.T) {
		fixture := newDerivedAbsenceFixture(t, "no-op", 0, 0, domain.AlertStateFiring)
		defer fixture.repository.Close()
		prepared := fixture.instance
		prepared.LastEvaluatedAt = timePointerForStore(fixture.now)
		prepared, err := fixture.repository.UpdateAlertInstanceEvaluationCursor(context.Background(), prepared.ID,
			prepared.Revision, nil, prepared.LastEvaluatedAt, nil)
		if err != nil {
			t.Fatal(err)
		}
		evidence := derivedEvidenceForTest(t, fixture.server.ID, fixture.now, 5*time.Minute)
		result, err := fixture.repository.ApplyAlertTransition(context.Background(),
			derivedAbsenceRequest(t, fixture, prepared, evidence))
		if err != nil || result.Status != alertcore.TransitionNoOp || result.Instance.Revision != prepared.Revision ||
			countTransitionEvents(t, fixture.repository) != 0 {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})

	t.Run("event failure rolls back", func(t *testing.T) {
		fixture := newDerivedAbsenceFixture(t, "rollback", 0, 0, domain.AlertStateOK)
		defer fixture.repository.Close()
		if _, err := fixture.repository.db.Exec(`CREATE TRIGGER fail_derived_event BEFORE INSERT ON alert_transition_events
			BEGIN SELECT RAISE(ABORT, 'forced derived event failure'); END;`); err != nil {
			t.Fatal(err)
		}
		evidence := derivedEvidenceForTest(t, fixture.server.ID, fixture.now, 5*time.Minute)
		if _, err := fixture.repository.ApplyAlertTransition(context.Background(),
			derivedAbsenceRequest(t, fixture, fixture.instance, evidence)); err == nil {
			t.Fatal("forced event failure was ignored")
		}
		assertDerivedAbsenceUnchanged(t, fixture)
	})
}

func TestFreshMetricsRecoverDerivedAbsence(t *testing.T) {
	fixture := newDerivedAbsenceFixture(t, "fresh-recovery", 0, 60, domain.AlertStateFiring)
	defer fixture.repository.Close()
	ctx := context.Background()
	sample := insertTransitionSample(t, fixture.repository, fixture.server.ID, fixture.now)
	freshness := 5 * time.Minute
	conditionFalse := false
	observation := alertcore.Observation{Status: alertcore.ObservationValid,
		Identity: fmt.Sprintf("metrics_sample:%d", sample.ID), ObservedAt: sample.Timestamp,
		ExpiresAt: sample.Timestamp.Add(freshness), Condition: &conditionFalse}
	service := alertcore.NewTransitionService(fixture.repository)

	decision, err := alertcore.Evaluate(fixture.rule, fixture.instance, observation, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	started, err := service.Apply(ctx, alertcore.TransitionRequest{RuleID: fixture.rule.ID, InstanceID: fixture.instance.ID,
		SampleID: &sample.ID, Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample,
			SourceID: sample.ID, SourceTimestamp: sample.Timestamp}, Decision: decision})
	if err != nil || started.Status != alertcore.TransitionCheckpointApplied || started.Instance.RecoveryStartedAt == nil {
		t.Fatalf("recovery start=%+v err=%v", started, err)
	}
	assertWatermark(t, started.Instance, domain.AlertObservationMetricsSample, sample.ID, sample.Timestamp)

	boundary := fixture.now.Add(time.Minute)
	observation.ExpiresAt = boundary.Add(time.Minute)
	decision, err = alertcore.Evaluate(fixture.rule, started.Instance, observation, boundary)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := service.Apply(ctx, alertcore.TransitionRequest{RuleID: fixture.rule.ID, InstanceID: fixture.instance.ID,
		SampleID: &sample.ID, Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample,
			SourceID: sample.ID, SourceTimestamp: sample.Timestamp}, Decision: decision})
	if err != nil || resolved.Status != alertcore.TransitionApplied || resolved.Instance.State != domain.AlertStateResolved ||
		resolved.Event == nil || resolved.Event.Type != domain.AlertEventResolved {
		t.Fatalf("resolved=%+v err=%v", resolved, err)
	}
}

func TestFreshMetricsClearsPendingAbsence(t *testing.T) {
	fixture := newDerivedAbsenceFixture(t, "fresh-pending", 60, 0, domain.AlertStateOK)
	defer fixture.repository.Close()
	ctx := context.Background()
	evidence := derivedEvidenceForTest(t, fixture.server.ID, fixture.now, 5*time.Minute)
	pending, err := fixture.repository.ApplyAlertTransition(ctx,
		derivedAbsenceRequest(t, fixture, fixture.instance, evidence))
	if err != nil || pending.Instance.State != domain.AlertStatePending {
		t.Fatalf("pending=%+v err=%v", pending, err)
	}
	sample := insertTransitionSample(t, fixture.repository, fixture.server.ID, fixture.now.Add(time.Second))
	conditionFalse := false
	observation := alertcore.Observation{Status: alertcore.ObservationValid,
		Identity: fmt.Sprintf("metrics_sample:%d", sample.ID), ObservedAt: sample.Timestamp,
		ExpiresAt: sample.Timestamp.Add(5 * time.Minute), Condition: &conditionFalse}
	decision, err := alertcore.Evaluate(fixture.rule, pending.Instance, observation, sample.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	cleared, err := fixture.repository.ApplyAlertTransition(ctx, alertcore.TransitionRequest{
		RuleID: fixture.rule.ID, InstanceID: fixture.instance.ID, SampleID: &sample.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample,
			SourceID: sample.ID, SourceTimestamp: sample.Timestamp}, Decision: decision})
	if err != nil || cleared.Status != alertcore.TransitionApplied || cleared.Instance.State != domain.AlertStateOK ||
		cleared.Event == nil || cleared.Event.Type != domain.AlertEventPendingCleared {
		t.Fatalf("cleared=%+v err=%v", cleared, err)
	}
	assertWatermark(t, cleared.Instance, domain.AlertObservationMetricsSample, sample.ID, sample.Timestamp)
}

func TestDerivedAbsenceImmediateTransactionSerialization(t *testing.T) {
	fixture := newDerivedAbsenceFixture(t, "immediate", 0, 0, domain.AlertStateOK)
	defer fixture.repository.Close()
	ctx := context.Background()
	tx, err := beginAlertTransition(ctx, fixture.repository.db, true)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	evidence := derivedEvidenceForTest(t, fixture.server.ID, fixture.now, 5*time.Minute)
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM metrics_samples WHERE server_id=? AND timestamp>=?)`,
		fixture.server.ID, formatTime(evidence.Cutoff)).Scan(&exists); err != nil || exists != 0 {
		t.Fatalf("absence verification exists=%d err=%v", exists, err)
	}

	conn, err := fixture.repository.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=0`); err != nil {
		t.Fatal(err)
	}
	_, insertErr := conn.ExecContext(ctx, `INSERT INTO metrics_samples(server_id,timestamp) VALUES(?,?)`,
		fixture.server.ID, formatTime(fixture.now))
	if insertErr == nil || !isSQLiteContention(insertErr) {
		t.Fatalf("concurrent writer error=%v, want SQLite contention", insertErr)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO metrics_samples(server_id,timestamp) VALUES(?,?)`,
		fixture.server.ID, formatTime(fixture.now)); err != nil {
		t.Fatalf("writer did not proceed after commit: %v", err)
	}
}

type derivedAbsenceFixture struct {
	repository *Store
	server     domain.Server
	rule       domain.AlertRule
	instance   domain.AlertInstance
	now        time.Time
}

func newDerivedAbsenceFixture(t *testing.T, name string, duration, recovery int64, state domain.AlertState) derivedAbsenceFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	server := createAlertTestServer(t, repository, "derived-"+sanitizeFixtureName(name))
	ruleInput := alertTestRule(server.ID)
	ruleInput.Name = "No monitoring data " + name
	ruleInput.Metric = domain.AlertMetricNoMonitoringData
	ruleInput.Operator, ruleInput.Threshold, ruleInput.RecoveryThreshold = nil, nil, nil
	ruleInput.DurationSeconds, ruleInput.RecoveryDurationSeconds = duration, recovery
	rule, err := repository.CreateAlertRuleDefinition(ctx, ruleInput)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	input := domain.AlertInstance{RuleID: rule.ID, ServerID: server.ID, State: state}
	if state == domain.AlertStatePending || state == domain.AlertStateFiring {
		input.FirstBreachAt = timePointerForStore(now.Add(-time.Minute))
	}
	if state == domain.AlertStateFiring {
		input.FiringAt = timePointerForStore(now.Add(-30 * time.Second))
	}
	instance, err := repository.CreateAlertInstance(ctx, input)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	return derivedAbsenceFixture{repository: repository, server: server, rule: rule, instance: instance, now: now}
}

func derivedEvidenceForTest(t *testing.T, serverID int64, evaluatedAt time.Time, freshness time.Duration) alertcore.DerivedAbsenceEvidence {
	t.Helper()
	evidence, err := alertcore.NewDerivedAbsenceEvidence(serverID, evaluatedAt, freshness)
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}

func derivedAbsenceRequest(t *testing.T, fixture derivedAbsenceFixture, instance domain.AlertInstance,
	evidence alertcore.DerivedAbsenceEvidence) alertcore.TransitionRequest {
	t.Helper()
	decision, err := alertcore.Evaluate(fixture.rule, instance,
		alertcore.Observation{Status: alertcore.ObservationVerifiedAbsence, DerivedAbsence: &evidence}, evidence.EvaluatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return alertcore.TransitionRequest{RuleID: fixture.rule.ID, InstanceID: instance.ID,
		DerivedAbsence: &evidence, Decision: decision}
}

func assertDerivedAbsenceUnchanged(t *testing.T, fixture derivedAbsenceFixture) {
	t.Helper()
	loaded, err := fixture.repository.GetAlertInstance(context.Background(), fixture.instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Revision != fixture.instance.Revision || loaded.State != fixture.instance.State ||
		loaded.LastObservation != nil || loaded.LastEvaluatedSampleID != nil || countTransitionEvents(t, fixture.repository) != 0 {
		t.Fatalf("derived absence failure changed state: %+v", loaded)
	}
	assertAlertTestDatabaseHealthy(t, fixture.repository)
}

var _ alertTransitionTransaction = (*sql.Tx)(nil)
