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

func TestAlertObservationWatermarkOrderingAndReevaluation(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "watermark-order", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	ctx := context.Background()
	service := alertcore.NewTransitionService(fixture.Repository)
	baseTime := fixture.Sample.Timestamp

	first := checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt, &fixture.Sample.ID, floatPointerForStore(90))
	result, err := service.Apply(ctx, first)
	if err != nil || result.Status != alertcore.TransitionCheckpointApplied || result.Instance.LastObservation == nil {
		t.Fatalf("first watermark = %+v, %v", result, err)
	}
	assertWatermark(t, result.Instance, domain.AlertObservationMetricsSample, fixture.Sample.ID, baseTime)

	older := insertTransitionSample(t, fixture.Repository, fixture.Instance.ServerID, baseTime.Add(-time.Minute))
	olderRequest := checkpointForInstance(fixture, result.Instance, older, fixture.Request.Decision.EvaluatedAt.Add(time.Minute), 89)
	if _, err := service.Apply(ctx, olderRequest); !errors.Is(err, ErrObservationOutOfOrder) {
		t.Fatalf("older observation error = %v", err)
	}
	unchanged, _ := fixture.Repository.GetAlertInstance(ctx, fixture.Instance.ID)
	if unchanged.Revision != result.Instance.Revision {
		t.Fatalf("older observation changed revision: %+v", unchanged)
	}

	sameRequest := checkpointForInstance(fixture, result.Instance, fixture.Sample,
		fixture.Request.Decision.EvaluatedAt.Add(2*time.Minute), 88)
	sameResult, err := service.Apply(ctx, sameRequest)
	if err != nil || sameResult.Status != alertcore.TransitionCheckpointApplied {
		t.Fatalf("same observation reevaluation = %+v, %v", sameResult, err)
	}
	assertWatermark(t, sameResult.Instance, domain.AlertObservationMetricsSample, fixture.Sample.ID, baseTime)

	var equalHigher domain.MetricSample
	for equalHigher.ID < 10 {
		equalHigher = insertTransitionSample(t, fixture.Repository, fixture.Instance.ServerID, baseTime)
	}
	higherRequest := checkpointForInstance(fixture, sameResult.Instance, equalHigher,
		fixture.Request.Decision.EvaluatedAt.Add(3*time.Minute), 87)
	higherResult, err := service.Apply(ctx, higherRequest)
	if err != nil {
		t.Fatal(err)
	}
	assertWatermark(t, higherResult.Instance, domain.AlertObservationMetricsSample, equalHigher.ID, baseTime)

	lowerAtSameTime := checkpointForInstance(fixture, higherResult.Instance, fixture.Sample,
		fixture.Request.Decision.EvaluatedAt.Add(4*time.Minute), 86)
	if _, err := service.Apply(ctx, lowerAtSameTime); !errors.Is(err, ErrObservationOutOfOrder) {
		t.Fatalf("equal-time lower ID error = %v", err)
	}
	if equalHigher.ID <= 9 {
		t.Fatalf("numeric ID fixture did not exercise numeric ordering: %d", equalHigher.ID)
	}
}

func TestAlertObservationWatermarkOnlyCheckpointAndTrueNoOp(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "watermark-only", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	ctx := context.Background()
	evaluatedAt := fixture.Request.Decision.EvaluatedAt
	observed := 90.0
	prepared, err := fixture.Repository.UpdateAlertInstanceEvaluationCursor(ctx, fixture.Instance.ID,
		fixture.Instance.Revision, &fixture.Sample.ID, &evaluatedAt, &observed)
	if err != nil {
		t.Fatal(err)
	}
	fixture.Instance = prepared
	request := checkpointRequest(fixture, evaluatedAt, &fixture.Sample.ID, &observed)
	result, err := fixture.Repository.ApplyAlertTransition(ctx, request)
	if err != nil || result.Status != alertcore.TransitionCheckpointApplied || result.Event != nil ||
		result.Instance.Revision != prepared.Revision+1 {
		t.Fatalf("watermark-only checkpoint = %+v, %v", result, err)
	}
	assertWatermark(t, result.Instance, domain.AlertObservationMetricsSample, fixture.Sample.ID, fixture.Sample.Timestamp)

	request.Decision.ExpectedInstanceRevision = result.Instance.Revision
	result2, err := fixture.Repository.ApplyAlertTransition(ctx, request)
	if err != nil || result2.Status != alertcore.TransitionNoOp || result2.Instance.Revision != result.Instance.Revision {
		t.Fatalf("same watermark true no-op = %+v, %v", result2, err)
	}
}

func TestSameObservationCompletesPendingDuration(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "same-observation-pending", domain.AlertStatePending,
		domain.AlertStateFiring, domain.AlertEventFiringStarted)
	defer fixture.Repository.Close()
	ctx := context.Background()
	now := fixture.Request.Decision.EvaluatedAt
	fixture.Instance.FirstBreachAt = timePointerForStore(now)
	updated, err := fixture.Repository.UpdateAlertInstanceState(ctx, fixture.Instance)
	if err != nil {
		t.Fatal(err)
	}
	fixture.Instance = updated
	value := 90.0
	observation := alertcore.Observation{Status: alertcore.ObservationValid,
		Identity: fmt.Sprintf("metrics_sample:%d", fixture.Sample.ID), ObservedAt: fixture.Sample.Timestamp,
		ExpiresAt: now.Add(20 * time.Minute), Value: &value}
	decision, err := alertcore.Evaluate(fixture.Rule, fixture.Instance, observation, now)
	if err != nil {
		t.Fatal(err)
	}
	first, err := fixture.Repository.ApplyAlertTransition(ctx, alertcore.TransitionRequest{
		RuleID: fixture.Rule.ID, InstanceID: fixture.Instance.ID, SampleID: &fixture.Sample.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: fixture.Sample.ID, SourceTimestamp: fixture.Sample.Timestamp},
		Decision:    decision,
	})
	if err != nil || first.Status != alertcore.TransitionCheckpointApplied {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	boundary := now.Add(time.Duration(fixture.Rule.DurationSeconds) * time.Second)
	decision, err = alertcore.Evaluate(fixture.Rule, first.Instance, observation, boundary)
	if err != nil {
		t.Fatal(err)
	}
	second, err := fixture.Repository.ApplyAlertTransition(ctx, alertcore.TransitionRequest{
		RuleID: fixture.Rule.ID, InstanceID: fixture.Instance.ID, SampleID: &fixture.Sample.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: fixture.Sample.ID, SourceTimestamp: fixture.Sample.Timestamp},
		Decision:    decision,
	})
	if err != nil || second.Status != alertcore.TransitionApplied || second.Event == nil || second.Event.Type != domain.AlertEventFiringStarted {
		t.Fatalf("second=%+v err=%v", second, err)
	}
	if countTransitionEvents(t, fixture.Repository) != 1 {
		t.Fatal("same observation created wrong event count")
	}
}

func TestAlertObservationWatermarkSurvivesSourceDeletion(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "watermark-retention", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	ctx := context.Background()
	accepted, err := fixture.Repository.ApplyAlertTransition(ctx,
		checkpointRequest(fixture, fixture.Request.Decision.EvaluatedAt, &fixture.Sample.ID, floatPointerForStore(90)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.Repository.db.ExecContext(ctx, `DELETE FROM metrics_samples WHERE id=?`, fixture.Sample.ID); err != nil {
		t.Fatal(err)
	}
	reloaded, err := fixture.Repository.GetAlertInstance(ctx, fixture.Instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertWatermark(t, reloaded, domain.AlertObservationMetricsSample, fixture.Sample.ID, fixture.Sample.Timestamp)
	older := insertTransitionSample(t, fixture.Repository, fixture.Instance.ServerID, fixture.Sample.Timestamp.Add(-time.Minute))
	request := checkpointForInstance(fixture, reloaded, older, fixture.Request.Decision.EvaluatedAt.Add(time.Minute), 80)
	if _, err := fixture.Repository.ApplyAlertTransition(ctx, request); !errors.Is(err, ErrObservationOutOfOrder) {
		t.Fatalf("older observation after source deletion error = %v", err)
	}
	if accepted.Instance.LastObservation == nil {
		t.Fatal("accepted watermark missing")
	}
}

func TestConcurrentObservationWatermarksRequireReevaluation(t *testing.T) {
	for iteration := 0; iteration < 5; iteration++ {
		fixture := newPersistentTransitionFixture(t, fmt.Sprintf("watermark-race-%d", iteration), domain.AlertStateOK,
			domain.AlertStatePending, domain.AlertEventPendingStarted)
		newer := insertTransitionSample(t, fixture.Repository, fixture.Instance.ServerID, fixture.Sample.Timestamp.Add(time.Minute))
		older := insertTransitionSample(t, fixture.Repository, fixture.Instance.ServerID, fixture.Sample.Timestamp)
		newerRequest := checkpointForInstance(fixture, fixture.Instance, newer, fixture.Request.Decision.EvaluatedAt.Add(time.Minute), 91)
		olderRequest := checkpointForInstance(fixture, fixture.Instance, older, fixture.Request.Decision.EvaluatedAt.Add(time.Minute), 89)
		start := make(chan struct{})
		results := make(chan error, 2)
		var wait sync.WaitGroup
		for _, request := range []alertcore.TransitionRequest{newerRequest, olderRequest} {
			request := request
			wait.Add(1)
			go func() {
				defer wait.Done()
				<-start
				_, err := fixture.Repository.ApplyAlertTransition(context.Background(), request)
				results <- err
			}()
		}
		close(start)
		wait.Wait()
		close(results)
		successes, conflicts := 0, 0
		for err := range results {
			if err == nil {
				successes++
			} else if errors.Is(err, ErrConflict) {
				conflicts++
			} else {
				t.Fatalf("race error=%v", err)
			}
		}
		if successes != 1 || conflicts != 1 {
			t.Fatalf("race successes=%d conflicts=%d", successes, conflicts)
		}
		current, err := fixture.Repository.GetAlertInstance(context.Background(), fixture.Instance.ID)
		if err != nil {
			t.Fatal(err)
		}
		if current.LastObservation.SourceID == newer.ID {
			retry := checkpointForInstance(fixture, current, older, fixture.Request.Decision.EvaluatedAt.Add(2*time.Minute), 89)
			if _, err := fixture.Repository.ApplyAlertTransition(context.Background(), retry); !errors.Is(err, ErrObservationOutOfOrder) {
				t.Fatalf("older retry=%v", err)
			}
		} else {
			retry := checkpointForInstance(fixture, current, newer, fixture.Request.Decision.EvaluatedAt.Add(2*time.Minute), 91)
			advanced, err := fixture.Repository.ApplyAlertTransition(context.Background(), retry)
			if err != nil {
				t.Fatal(err)
			}
			assertWatermark(t, advanced.Instance, domain.AlertObservationMetricsSample, newer.ID, newer.Timestamp)
		}
		fixture.Repository.Close()
	}
}

func TestMonitoringObservationWatermarkValidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "monitor-watermark")
	ruleInput := alertTestRule(server.ID)
	ruleInput.Name = "Server offline"
	ruleInput.Metric = domain.AlertMetricServerOffline
	ruleInput.Operator, ruleInput.Threshold, ruleInput.RecoveryThreshold = nil, nil, nil
	rule, err := repository.CreateAlertRuleDefinition(ctx, ruleInput)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := repository.CreateAlertInstance(ctx, domain.AlertInstance{RuleID: rule.ID, ServerID: server.ID})
	if err != nil {
		t.Fatal(err)
	}
	checkedAt := time.Date(2026, 8, 5, 10, 5, 0, 0, time.UTC)
	pointID := insertMonitoringPoint(t, repository, server.ID, "online", checkedAt)
	request := monitoringCheckpoint(rule, instance, pointID, checkedAt, checkedAt.Add(time.Minute))
	result, err := repository.ApplyAlertTransition(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	assertWatermark(t, result.Instance, domain.AlertObservationMonitoringHistory, pointID, checkedAt)
	metricSample := insertTransitionSample(t, repository, server.ID, checkedAt)
	wrongSource := alertcore.TransitionRequest{
		RuleID: rule.ID, InstanceID: instance.ID, SampleID: &metricSample.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMetricsSample, SourceID: metricSample.ID, SourceTimestamp: metricSample.Timestamp},
		Decision: alertcore.EvaluationDecision{NextState: result.Instance.State, ExpectedRuleRevision: rule.Revision,
			ExpectedInstanceRevision: result.Instance.Revision, EvaluatedAt: checkedAt.Add(time.Minute),
			ObservationStatus: alertcore.ObservationValid, ObservationIdentity: fmt.Sprintf("metrics_sample:%d", metricSample.ID),
			ObservationTimestamp: metricSample.Timestamp},
	}
	if _, err := repository.ApplyAlertTransition(ctx, wrongSource); err == nil {
		t.Fatal("metrics source accepted for server_offline rule")
	}

	wrongTime := request
	wrongTime.Decision.ExpectedInstanceRevision = result.Instance.Revision
	wrongTime.Observation = &alertcore.ObservationReference{Source: domain.AlertObservationMonitoringHistory, SourceID: pointID, SourceTimestamp: checkedAt.Add(time.Second)}
	wrongTime.Decision.ObservationTimestamp = checkedAt.Add(time.Second)
	wrongTime.Decision.ObservationIdentity = fmt.Sprintf("monitoring_history:%d", pointID)
	if _, err := repository.ApplyAlertTransition(ctx, wrongTime); err == nil {
		t.Fatal("timestamp mismatch accepted")
	}

	other := createAlertTestServer(t, repository, "monitor-watermark-other")
	otherID := insertMonitoringPoint(t, repository, other.ID, "offline", checkedAt.Add(time.Minute))
	cross := monitoringCheckpoint(rule, result.Instance, otherID, checkedAt.Add(time.Minute), checkedAt.Add(2*time.Minute))
	if _, err := repository.ApplyAlertTransition(ctx, cross); err == nil {
		t.Fatal("cross-server monitoring point accepted")
	}

	invalidID := insertMonitoringPoint(t, repository, server.ID, "unknown", checkedAt.Add(2*time.Minute))
	invalid := monitoringCheckpoint(rule, result.Instance, invalidID, checkedAt.Add(2*time.Minute), checkedAt.Add(3*time.Minute))
	if _, err := repository.ApplyAlertTransition(ctx, invalid); err == nil {
		t.Fatal("unsupported monitoring state accepted")
	}
	missing := monitoringCheckpoint(rule, result.Instance, 999999, checkedAt.Add(3*time.Minute), checkedAt.Add(4*time.Minute))
	if _, err := repository.ApplyAlertTransition(ctx, missing); err == nil {
		t.Fatal("missing monitoring point accepted")
	}
}

func TestAlertObservationWatermarkMigrationFromVersion6(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, err := DatabasePath(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := openSQLite(path, time.Second, true, false)
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range migrations[:6] {
		if err := applyOneMigration(ctx, db, migration, "version-6-test"); err != nil {
			t.Fatal(err)
		}
	}
	now := formatTime(time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC))
	serverResult, err := db.ExecContext(ctx, `INSERT INTO servers(name,host,port,username,auth_type,credential_ciphertext,created_at,updated_at) VALUES('v6-watermark','127.0.0.1',22,'infra','password','cipher',?,?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	serverID, _ := serverResult.LastInsertId()
	ruleResult, err := db.ExecContext(ctx, `INSERT INTO alert_rule_definitions(name,target_type,server_id,metric,operator,threshold,duration_seconds,recovery_duration_seconds,severity,enabled,created_at,updated_at) VALUES('v6 rule','server',?,'cpu_usage_percent','greater_than',80,0,0,'warning',1,?,?)`, serverID, now, now)
	if err != nil {
		t.Fatal(err)
	}
	ruleID, _ := ruleResult.LastInsertId()
	instanceResult, err := db.ExecContext(ctx, `INSERT INTO alert_instances(rule_id,server_id,state,created_at,updated_at) VALUES(?,?,'OK',?,?)`, ruleID, serverID, now, now)
	if err != nil {
		t.Fatal(err)
	}
	instanceID, _ := instanceResult.LastInsertId()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	options := DefaultOpenOptions()
	options.DisableBackup = true
	repository, err := OpenWithOptions(ctx, dir, testVault(t, dir), options)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	instance, err := repository.GetAlertInstance(ctx, instanceID)
	if err != nil || instance.LastObservation != nil || instance.RuleID != ruleID {
		t.Fatalf("upgraded instance=%+v err=%v", instance, err)
	}
	status, err := InspectMigrations(ctx, path, time.Second)
	if err != nil || status.CurrentVersion != 10 || status.LatestVersion != 10 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	var source, sourceAt any
	var sourceID any
	if err := repository.db.QueryRowContext(ctx, `SELECT last_observation_source,last_observation_source_id,last_observation_source_at FROM alert_instances WHERE id=?`, instanceID).Scan(&source, &sourceID, &sourceAt); err != nil {
		t.Fatal(err)
	}
	if source != nil || sourceID != nil || sourceAt != nil {
		t.Fatalf("legacy watermark values = %v %v %v", source, sourceID, sourceAt)
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func TestAlertInstancePartialWatermarkScanRejected(t *testing.T) {
	fixture := newPersistentTransitionFixture(t, "partial-watermark", domain.AlertStateOK,
		domain.AlertStatePending, domain.AlertEventPendingStarted)
	defer fixture.Repository.Close()
	if _, err := fixture.Repository.db.Exec(`UPDATE alert_instances SET last_observation_source='metrics_sample' WHERE id=?`, fixture.Instance.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.Repository.GetAlertInstance(context.Background(), fixture.Instance.ID); err == nil {
		t.Fatal("partial watermark was accepted")
	}
}

func TestCreateAlertInstanceWithObservationWatermark(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "create-watermark")
	rule, err := repository.CreateAlertRuleDefinition(ctx, alertTestRule(server.ID))
	if err != nil {
		t.Fatal(err)
	}
	sample := insertTransitionSample(t, repository, server.ID, time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC))
	created, err := repository.CreateAlertInstance(ctx, domain.AlertInstance{RuleID: rule.ID, ServerID: server.ID,
		LastObservation: &domain.AlertObservationWatermark{Source: domain.AlertObservationMetricsSample, SourceID: sample.ID, SourceAt: sample.Timestamp}})
	if err != nil {
		t.Fatal(err)
	}
	assertWatermark(t, created, domain.AlertObservationMetricsSample, sample.ID, sample.Timestamp)
}

func checkpointForInstance(fixture persistentTransitionFixture, instance domain.AlertInstance, sample domain.MetricSample, evaluatedAt time.Time, value float64) alertcore.TransitionRequest {
	fixture.Instance = instance
	fixture.Sample = sample
	request := checkpointRequest(fixture, evaluatedAt, &sample.ID, &value)
	request.Decision.ExpectedInstanceRevision = instance.Revision
	return request
}

func monitoringCheckpoint(rule domain.AlertRule, instance domain.AlertInstance, sourceID int64, sourceAt, evaluatedAt time.Time) alertcore.TransitionRequest {
	return alertcore.TransitionRequest{
		RuleID: rule.ID, InstanceID: instance.ID,
		Observation: &alertcore.ObservationReference{Source: domain.AlertObservationMonitoringHistory, SourceID: sourceID, SourceTimestamp: sourceAt},
		Decision: alertcore.EvaluationDecision{
			NextState: instance.State, ExpectedRuleRevision: rule.Revision, ExpectedInstanceRevision: instance.Revision,
			EvaluatedAt: evaluatedAt, ObservationStatus: alertcore.ObservationValid,
			ObservationIdentity: fmt.Sprintf("monitoring_history:%d", sourceID), ObservationTimestamp: sourceAt,
			Lifecycle: alertcore.LifecycleTimestamps{FirstBreachAt: instance.FirstBreachAt, FiringAt: instance.FiringAt,
				RecoveryStartedAt: instance.RecoveryStartedAt, ResolvedAt: instance.ResolvedAt},
		},
	}
}

func insertMonitoringPoint(t *testing.T, repository *Store, serverID int64, state string, checkedAt time.Time) int64 {
	t.Helper()
	result, err := repository.db.ExecContext(context.Background(), `INSERT INTO monitoring_history(server_id,state,checked_at) VALUES(?,?,?)`, serverID, state, formatTime(checkedAt))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := result.LastInsertId()
	return id
}

func assertWatermark(t *testing.T, instance domain.AlertInstance, source domain.AlertObservationSource, id int64, at time.Time) {
	t.Helper()
	if instance.LastObservation == nil || instance.LastObservation.Source != source ||
		instance.LastObservation.SourceID != id || !instance.LastObservation.SourceAt.Equal(at) {
		t.Fatalf("watermark = %+v, want %s:%d at %s", instance.LastObservation, source, id, at)
	}
}
