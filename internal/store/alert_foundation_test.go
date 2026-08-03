package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestTransitionEventRuleDeletionPreservesHistory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	fixture := createTransitionEventFixture(t, repository, "rule-delete")
	before := fixture.Event
	if _, err := repository.db.ExecContext(ctx, `
		CREATE TABLE deletion_trace(sequence INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL);
		CREATE TRIGGER trace_instance_delete AFTER DELETE ON alert_instances
		BEGIN
			INSERT INTO deletion_trace(action) VALUES ('instance_deleted');
		END;
		CREATE TRIGGER trace_event_references AFTER UPDATE OF rule_id, instance_id ON alert_transition_events
		BEGIN
			INSERT INTO deletion_trace(action) VALUES (
				CASE
					WHEN NEW.rule_id IS NULL AND NEW.instance_id IS NULL THEN 'event_rule_and_instance_null'
					WHEN NEW.rule_id IS NULL THEN 'event_rule_null'
					WHEN NEW.instance_id IS NULL THEN 'event_instance_null'
					ELSE 'event_references_other'
				END
			);
		END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.db.ExecContext(ctx, `UPDATE alert_transition_events SET rule_id=? WHERE id=?`, fixture.Rule2.ID, fixture.Event.ID); err == nil || !strings.Contains(err.Error(), "relationships may only be cleared") {
		t.Fatalf("direct relationship reassignment error = %v", err)
	}
	if _, err := repository.db.ExecContext(ctx, `DELETE FROM alert_rule_definitions WHERE id=?`, fixture.Rule1.ID); err != nil {
		t.Fatalf("rule deletion/FK nullification: %v", err)
	}
	after, err := repository.getAlertTransitionEvent(ctx, fixture.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	expected := before
	expected.RuleID = nil
	expected.InstanceID = nil
	if !reflect.DeepEqual(after, expected) {
		t.Fatalf("event changed beyond expected FK nullification:\nbefore=%+v\nafter=%+v", before, after)
	}
	traceRows, err := repository.db.QueryContext(ctx, `SELECT action FROM deletion_trace ORDER BY sequence`)
	if err != nil {
		t.Fatal(err)
	}
	var trace []string
	for traceRows.Next() {
		var action string
		if err := traceRows.Scan(&action); err != nil {
			traceRows.Close()
			t.Fatal(err)
		}
		trace = append(trace, action)
	}
	traceRows.Close()
	wantTrace := []string{"event_rule_null", "event_rule_and_instance_null", "instance_deleted"}
	if !reflect.DeepEqual(trace, wantTrace) {
		t.Fatalf("rule deletion cascade order = %v, want %v", trace, wantTrace)
	}
	t.Logf("rule deletion cascade order: %v", trace)
	assertAlertTestDatabaseHealthy(t, repository)
}

func createAlertTestServer(t *testing.T, repository *Store, name string) domain.Server {
	t.Helper()
	server, err := repository.CreateServer(context.Background(), domain.ServerInput{
		Name: name, Host: "127.0.0.1", Port: 22, Username: "infra",
		AuthType: domain.AuthPassword, Password: "test-only-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func alertTestRule(serverID int64) domain.AlertRule {
	operator := domain.AlertOperatorGreaterThanOrEqual
	threshold, recovery := 85.0, 75.0
	return domain.AlertRule{
		Name: "High CPU", TargetType: "server", ServerID: serverID,
		Metric: domain.AlertMetricCPUUsagePercent, Operator: &operator,
		Threshold: &threshold, RecoveryThreshold: &recovery, DurationSeconds: 300,
		RecoveryDurationSeconds: 120, Severity: domain.AlertSeverityWarning, Enabled: true,
	}
}

func alertTestEvent(rule domain.AlertRule, instanceID int64, eventKey string, eventType domain.AlertEventType, from, to domain.AlertState) domain.AlertEvent {
	return domain.AlertEvent{
		EventKey: eventKey, InstanceID: &instanceID, RuleID: &rule.ID, ServerID: &rule.ServerID,
		Type: eventType, FromState: &from, ToState: to, RuleRevision: rule.Revision,
		Metric: rule.Metric, Operator: rule.Operator, Threshold: rule.Threshold,
		RecoveryThreshold: rule.RecoveryThreshold, DurationSeconds: rule.DurationSeconds,
		RecoveryDurationSeconds: rule.RecoveryDurationSeconds, Severity: rule.Severity,
		OccurredAt: time.Now().UTC(),
	}
}

type transitionEventFixture struct {
	Server1, Server2     domain.Server
	Rule1, Rule2         domain.AlertRule
	Instance1, Instance2 domain.AlertInstance
	Sample1, Sample2     domain.MetricSample
	Event                domain.AlertEvent
}

func createTransitionEventFixture(t *testing.T, repository *Store, prefix string) transitionEventFixture {
	t.Helper()
	ctx := context.Background()
	var fixture transitionEventFixture
	fixture.Server1 = createAlertTestServer(t, repository, prefix+"-server-1")
	fixture.Server2 = createAlertTestServer(t, repository, prefix+"-server-2")
	var err error
	fixture.Rule1, err = repository.CreateAlertRuleDefinition(ctx, alertTestRule(fixture.Server1.ID))
	if err != nil {
		t.Fatal(err)
	}
	rule2 := alertTestRule(fixture.Server2.ID)
	rule2.Name = "Alternate rule"
	fixture.Rule2, err = repository.CreateAlertRuleDefinition(ctx, rule2)
	if err != nil {
		t.Fatal(err)
	}
	fixture.Instance1, err = repository.CreateAlertInstance(ctx, domain.AlertInstance{RuleID: fixture.Rule1.ID, ServerID: fixture.Server1.ID})
	if err != nil {
		t.Fatal(err)
	}
	fixture.Instance2, err = repository.CreateAlertInstance(ctx, domain.AlertInstance{RuleID: fixture.Rule2.ID, ServerID: fixture.Server2.ID})
	if err != nil {
		t.Fatal(err)
	}
	fixture.Sample1 = domain.MetricSample{ServerID: fixture.Server1.ID, Timestamp: time.Now().UTC(), MemoryTotal: 1, CPUUsage: 90}
	fixture.Sample2 = domain.MetricSample{ServerID: fixture.Server2.ID, Timestamp: time.Now().UTC().Add(time.Second), MemoryTotal: 1, CPUUsage: 91}
	for _, sample := range []*domain.MetricSample{&fixture.Sample1, &fixture.Sample2} {
		if err := repository.InsertMetricSample(ctx, *sample); err != nil {
			t.Fatal(err)
		}
		if err := repository.db.QueryRowContext(ctx, `SELECT id FROM metrics_samples WHERE server_id=? ORDER BY id DESC LIMIT 1`, sample.ServerID).Scan(&sample.ID); err != nil {
			t.Fatal(err)
		}
	}
	event := alertTestEvent(fixture.Rule1, fixture.Instance1.ID, prefix+":incident-1:pending",
		domain.AlertEventPendingStarted, domain.AlertStateOK, domain.AlertStatePending)
	event.SampleID = &fixture.Sample1.ID
	observed := 90.0
	event.ObservedValue = &observed
	fixture.Event, err = repository.AppendAlertEvent(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func assertAlertTestDatabaseHealthy(t *testing.T, repository *Store) {
	t.Helper()
	rows, err := repository.db.QueryContext(context.Background(), `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		rows.Close()
		t.Fatal("PRAGMA foreign_key_check reported a violation")
	}
	rows.Close()
	if err := integrityCheck(context.Background(), repository.db); err != nil {
		t.Fatalf("PRAGMA integrity_check: %v", err)
	}
}

func TestTransitionEventInstanceDeletionPreservesHistory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	fixture := createTransitionEventFixture(t, repository, "instance-delete")
	if _, err := repository.db.ExecContext(ctx, `DELETE FROM alert_instances WHERE id=?`, fixture.Instance1.ID); err != nil {
		t.Fatal(err)
	}
	after, err := repository.getAlertTransitionEvent(ctx, fixture.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	expected := fixture.Event
	expected.InstanceID = nil
	if !reflect.DeepEqual(after, expected) {
		t.Fatalf("instance deletion changed event content:\nbefore=%+v\nafter=%+v", fixture.Event, after)
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func TestTransitionEventServerDeletionPreservesHistory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	fixture := createTransitionEventFixture(t, repository, "server-delete")
	if _, err := repository.db.ExecContext(ctx, `DELETE FROM servers WHERE id=?`, fixture.Server1.ID); err != nil {
		t.Fatal(err)
	}
	after, err := repository.getAlertTransitionEvent(ctx, fixture.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	expected := fixture.Event
	expected.InstanceID = nil
	expected.RuleID = nil
	expected.ServerID = nil
	expected.SampleID = nil
	if !reflect.DeepEqual(after, expected) {
		t.Fatalf("server deletion changed event content:\nbefore=%+v\nafter=%+v", fixture.Event, after)
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func TestTransitionEventMetricSampleDeletionPreservesHistory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	fixture := createTransitionEventFixture(t, repository, "sample-delete")
	if _, err := repository.db.ExecContext(ctx, `DELETE FROM metrics_samples WHERE id=?`, fixture.Sample1.ID); err != nil {
		t.Fatal(err)
	}
	after, err := repository.getAlertTransitionEvent(ctx, fixture.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	expected := fixture.Event
	expected.SampleID = nil
	if !reflect.DeepEqual(after, expected) {
		t.Fatalf("sample deletion changed event content:\nbefore=%+v\nafter=%+v", fixture.Event, after)
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func TestTransitionEventTamperingRejectedAndReferencesMayBeCleared(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	fixture := createTransitionEventFixture(t, repository, "tamper")
	contentMutations := []struct {
		name string
		sql  string
	}{
		{"id", `UPDATE alert_transition_events SET id=id+10000 WHERE id=?`},
		{"event_key", `UPDATE alert_transition_events SET event_key='changed' WHERE id=?`},
		{"event_type", `UPDATE alert_transition_events SET event_type='PENDING_CLEARED' WHERE id=?`},
		{"from_state", `UPDATE alert_transition_events SET from_state='RESOLVED' WHERE id=?`},
		{"to_state", `UPDATE alert_transition_events SET to_state='FIRING' WHERE id=?`},
		{"rule_revision", `UPDATE alert_transition_events SET rule_revision=rule_revision+1 WHERE id=?`},
		{"metric", `UPDATE alert_transition_events SET metric='memory_usage_percent' WHERE id=?`},
		{"operator", `UPDATE alert_transition_events SET operator='less_than' WHERE id=?`},
		{"threshold", `UPDATE alert_transition_events SET threshold=threshold+1 WHERE id=?`},
		{"recovery_threshold", `UPDATE alert_transition_events SET recovery_threshold=recovery_threshold-1 WHERE id=?`},
		{"duration_seconds", `UPDATE alert_transition_events SET duration_seconds=duration_seconds+1 WHERE id=?`},
		{"recovery_duration_seconds", `UPDATE alert_transition_events SET recovery_duration_seconds=recovery_duration_seconds+1 WHERE id=?`},
		{"severity", `UPDATE alert_transition_events SET severity='critical' WHERE id=?`},
		{"observed_value", `UPDATE alert_transition_events SET observed_value=observed_value+1 WHERE id=?`},
		{"summary", `UPDATE alert_transition_events SET summary='changed' WHERE id=?`},
		{"correlation_id", `UPDATE alert_transition_events SET correlation_id='changed' WHERE id=?`},
		{"actor_type", `UPDATE alert_transition_events SET actor_type='user' WHERE id=?`},
		{"actor_id", `UPDATE alert_transition_events SET actor_id=123 WHERE id=?`},
		{"occurred_at", `UPDATE alert_transition_events SET occurred_at='2030-01-01T00:00:00Z' WHERE id=?`},
		{"created_at", `UPDATE alert_transition_events SET created_at='2030-01-01T00:00:00Z' WHERE id=?`},
	}
	for _, mutation := range contentMutations {
		t.Run(mutation.name, func(t *testing.T) {
			if _, err := repository.db.ExecContext(ctx, mutation.sql, fixture.Event.ID); err == nil || !strings.Contains(err.Error(), "immutable") {
				t.Fatalf("mutation error = %v", err)
			}
		})
	}
	relationshipMutations := []struct {
		name  string
		query string
		value int64
	}{
		{"rule_id", `UPDATE alert_transition_events SET rule_id=? WHERE id=?`, fixture.Rule2.ID},
		{"instance_id", `UPDATE alert_transition_events SET instance_id=? WHERE id=?`, fixture.Instance2.ID},
		{"server_id", `UPDATE alert_transition_events SET server_id=? WHERE id=?`, fixture.Server2.ID},
		{"sample_id", `UPDATE alert_transition_events SET sample_id=? WHERE id=?`, fixture.Sample2.ID},
	}
	for _, mutation := range relationshipMutations {
		t.Run(mutation.name, func(t *testing.T) {
			if _, err := repository.db.ExecContext(ctx, mutation.query, mutation.value, fixture.Event.ID); err == nil || !strings.Contains(err.Error(), "relationships may only be cleared") {
				t.Fatalf("relationship mutation error = %v", err)
			}
		})
	}
	if _, err := repository.db.ExecContext(ctx, `DELETE FROM alert_transition_events WHERE id=?`, fixture.Event.ID); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("direct delete error = %v", err)
	}
	if _, err := repository.AppendAlertEvent(ctx, fixture.Event); err == nil || !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Fatalf("duplicate event key error = %v", err)
	}
	afterFailures, err := repository.getAlertTransitionEvent(ctx, fixture.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(afterFailures, fixture.Event) {
		t.Fatalf("failed tampering changed event:\nbefore=%+v\nafter=%+v", fixture.Event, afterFailures)
	}
	if _, err := repository.db.ExecContext(ctx, `UPDATE alert_transition_events SET sample_id=NULL WHERE id=?`, fixture.Event.ID); err != nil {
		t.Fatalf("non-NULL to NULL relationship clear: %v", err)
	}
	if _, err := repository.db.ExecContext(ctx, `UPDATE alert_transition_events SET sample_id=? WHERE id=?`, fixture.Sample2.ID, fixture.Event.ID); err == nil || !strings.Contains(err.Error(), "relationships may only be cleared") {
		t.Fatalf("NULL to non-NULL relationship mutation error = %v", err)
	}
	afterClear, err := repository.getAlertTransitionEvent(ctx, fixture.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	expected := fixture.Event
	expected.SampleID = nil
	if !reflect.DeepEqual(afterClear, expected) {
		t.Fatalf("relationship clearing changed immutable content:\nbefore=%+v\nafter=%+v", fixture.Event, afterClear)
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func TestAlertRuleDefinitionStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "alert-rule-server")

	created, err := repository.CreateAlertRuleDefinition(ctx, alertTestRule(server.ID))
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == 0 || created.Revision != 1 || !created.Enabled || created.CreatedAt.IsZero() {
		t.Fatalf("created rule = %+v", created)
	}
	loaded, err := repository.GetAlertRuleDefinition(ctx, created.ID)
	if err != nil || loaded.Name != created.Name {
		t.Fatalf("loaded rule = %+v, err=%v", loaded, err)
	}
	listed, err := repository.ListAlertRuleDefinitions(ctx, server.ID, 10)
	if err != nil || len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("listed rules = %+v, err=%v", listed, err)
	}

	created.Name = "Sustained high CPU"
	updatedThreshold := 90.0
	created.Threshold = &updatedThreshold
	updated, err := repository.UpdateAlertRuleDefinition(ctx, created)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != "Sustained high CPU" || updated.Threshold == nil || *updated.Threshold != 90 || updated.Revision != 2 {
		t.Fatalf("updated rule = %+v", updated)
	}
	if _, err := repository.UpdateAlertRuleDefinition(ctx, created); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update error = %v, want ErrConflict", err)
	}
	disabled, err := repository.DisableAlertRuleDefinition(ctx, updated.ID, updated.Revision)
	if err != nil || disabled.Enabled || disabled.Revision != 3 {
		t.Fatalf("disabled rule = %+v, err=%v", disabled, err)
	}
	enabled, err := repository.EnableAlertRuleDefinition(ctx, disabled.ID, disabled.Revision)
	if err != nil || !enabled.Enabled || enabled.Revision != 4 {
		t.Fatalf("enabled rule = %+v, err=%v", enabled, err)
	}
}

func TestAlertRuleNamesAreUniquePerServerCaseInsensitively(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	firstServer := createAlertTestServer(t, repository, "rule-name-first")
	secondServer := createAlertTestServer(t, repository, "rule-name-second")
	first, err := repository.CreateAlertRuleDefinition(ctx, alertTestRule(firstServer.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateAlertRuleDefinition(ctx, alertTestRule(secondServer.ID)); err != nil {
		t.Fatalf("same name on another server: %v", err)
	}
	if _, err := repository.CreateAlertRuleDefinition(ctx, alertTestRule(firstServer.ID)); err == nil || !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Fatalf("same-server duplicate error = %v", err)
	}
	caseOnly := alertTestRule(firstServer.ID)
	caseOnly.Name = "high cpu"
	if _, err := repository.CreateAlertRuleDefinition(ctx, caseOnly); err == nil || !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Fatalf("same-server case-only duplicate error = %v", err)
	}
	other := alertTestRule(firstServer.ID)
	other.Name = "Memory pressure"
	other.Metric = domain.AlertMetricMemoryUsagePercent
	createdOther, err := repository.CreateAlertRuleDefinition(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	createdOther.Name = "HIGH CPU"
	if _, err := repository.UpdateAlertRuleDefinition(ctx, createdOther); err == nil || !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Fatalf("conflicting rename error = %v", err)
	}
	unchanged, err := repository.GetAlertRuleDefinition(ctx, createdOther.ID)
	if err != nil || unchanged.Name != "Memory pressure" || unchanged.Revision != 1 {
		t.Fatalf("conflicting rename was not rolled back: %+v, err=%v", unchanged, err)
	}
	if first.Name != "High CPU" {
		t.Fatalf("first rule unexpectedly changed: %+v", first)
	}
}

func TestConditionAlertRuleRoundTripUsesNullNumericFields(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "condition-rule-server")
	rule := alertTestRule(server.ID)
	rule.Name = "Server offline"
	rule.Metric = domain.AlertMetricServerOffline
	rule.Operator = nil
	rule.Threshold = nil
	rule.RecoveryThreshold = nil
	created, err := repository.CreateAlertRuleDefinition(ctx, rule)
	if err != nil {
		t.Fatal(err)
	}
	if created.Operator != nil || created.Threshold != nil || created.RecoveryThreshold != nil {
		t.Fatalf("condition rule numeric fields are not null: %+v", created)
	}
	var operator, threshold, recovery any
	if err := repository.db.QueryRowContext(ctx, `
		SELECT operator, threshold, recovery_threshold FROM alert_rule_definitions WHERE id=?`, created.ID).
		Scan(&operator, &threshold, &recovery); err != nil {
		t.Fatal(err)
	}
	if operator != nil || threshold != nil || recovery != nil {
		t.Fatalf("stored condition fields = operator:%v threshold:%v recovery:%v", operator, threshold, recovery)
	}
}

func TestAlertRuleUpdateRollsBackOnForeignKeyFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "alert-rollback-server")
	created, err := repository.CreateAlertRuleDefinition(ctx, alertTestRule(server.ID))
	if err != nil {
		t.Fatal(err)
	}
	created.Name = "must roll back"
	created.ServerID = server.ID + 9999
	if _, err := repository.UpdateAlertRuleDefinition(ctx, created); err == nil {
		t.Fatal("expected foreign key update failure")
	}
	loaded, err := repository.GetAlertRuleDefinition(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Name != "High CPU" || loaded.ServerID != server.ID || loaded.Revision != 1 {
		t.Fatalf("failed transaction changed rule: %+v", loaded)
	}
}

func TestAlertInstanceAndEventStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "alert-instance-server")
	rule, err := repository.CreateAlertRuleDefinition(ctx, alertTestRule(server.ID))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := repository.CreateAlertInstance(ctx, domain.AlertInstance{
		RuleID: rule.ID, ServerID: server.ID, State: domain.AlertStateOK,
	})
	if err != nil {
		t.Fatal(err)
	}
	if instance.State != domain.AlertStateOK || instance.Revision != 1 {
		t.Fatalf("created instance = %+v", instance)
	}
	loaded, err := repository.GetAlertInstanceForRule(ctx, rule.ID, server.ID)
	if err != nil || loaded.ID != instance.ID {
		t.Fatalf("loaded instance = %+v, err=%v", loaded, err)
	}

	breachAt := time.Date(2026, 8, 3, 8, 0, 0, 0, time.UTC)
	observed := 91.5
	instance.State = domain.AlertStatePending
	instance.FirstBreachAt = &breachAt
	instance.LastObservedValue = &observed
	instance, err = repository.UpdateAlertInstanceState(ctx, instance)
	if err != nil {
		t.Fatal(err)
	}
	if instance.State != domain.AlertStatePending || instance.Revision != 2 || instance.FirstBreachAt == nil {
		t.Fatalf("updated instance = %+v", instance)
	}

	sample := domain.MetricSample{
		ServerID: server.ID, Timestamp: breachAt, CPUUsage: observed,
		MemoryTotal: 1, LatencyMS: 12,
	}
	if err := repository.InsertMetricSample(ctx, sample); err != nil {
		t.Fatal(err)
	}
	if err := repository.db.QueryRowContext(ctx, `SELECT id FROM metrics_samples WHERE server_id=?`, server.ID).Scan(&sample.ID); err != nil {
		t.Fatal(err)
	}
	evaluatedAt := breachAt.Add(time.Minute)
	instance, err = repository.UpdateAlertInstanceEvaluationCursor(ctx, instance.ID, instance.Revision, &sample.ID, &evaluatedAt, &observed)
	if err != nil {
		t.Fatal(err)
	}
	if instance.LastEvaluatedSampleID == nil || *instance.LastEvaluatedSampleID != sample.ID || instance.Revision != 3 {
		t.Fatalf("cursor-updated instance = %+v", instance)
	}

	fromState := domain.AlertStateOK
	event, err := repository.AppendAlertEvent(ctx, domain.AlertEvent{
		EventKey: "rule:1:server:1:sample:1:pending", InstanceID: &instance.ID,
		RuleID: &rule.ID, ServerID: &server.ID, Type: domain.AlertEventPendingStarted,
		FromState: &fromState, ToState: domain.AlertStatePending, SampleID: &sample.ID,
		ObservedValue: &observed, RuleRevision: rule.Revision, Metric: rule.Metric,
		Operator: rule.Operator, Threshold: rule.Threshold, RecoveryThreshold: rule.RecoveryThreshold,
		DurationSeconds: rule.DurationSeconds, RecoveryDurationSeconds: rule.RecoveryDurationSeconds,
		Severity: rule.Severity, Summary: "CPU threshold breached", CorrelationID: "test-correlation",
		ActorType: "system", OccurredAt: breachAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.ID == 0 || event.CreatedAt.IsZero() {
		t.Fatalf("appended event = %+v", event)
	}
	byServer, err := repository.ListAlertEventsByServer(ctx, server.ID, 10)
	if err != nil || len(byServer) != 1 || byServer[0].EventKey != event.EventKey {
		t.Fatalf("server events = %+v, err=%v", byServer, err)
	}
	byRule, err := repository.ListAlertEventsByRule(ctx, rule.ID, 10)
	if err != nil || len(byRule) != 1 || byRule[0].ID != event.ID {
		t.Fatalf("rule events = %+v, err=%v", byRule, err)
	}
	if _, err := repository.AppendAlertEvent(ctx, event); err == nil || !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Fatalf("duplicate event error = %v", err)
	}
	if _, err := repository.db.ExecContext(ctx, `UPDATE alert_transition_events SET event_key='changed' WHERE id=?`, event.ID); err == nil || !strings.Contains(strings.ToLower(err.Error()), "immutable") {
		t.Fatalf("event key mutation error = %v", err)
	}
	if _, err := repository.db.ExecContext(ctx, `DELETE FROM alert_transition_events WHERE id=?`, event.ID); err == nil || !strings.Contains(strings.ToLower(err.Error()), "immutable") {
		t.Fatalf("event deletion error = %v", err)
	}
	secondIncident := event
	secondIncident.ID = 0
	secondIncident.EventKey = "rule:1:server:1:incident:2:pending"
	if _, err := repository.AppendAlertEvent(ctx, secondIncident); err != nil {
		t.Fatalf("separate incident event: %v", err)
	}
}

func TestAlertEventSnapshotSurvivesRuleUpdateAndFutureDeletion(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "snapshot-server")
	rule, err := repository.CreateAlertRuleDefinition(ctx, alertTestRule(server.ID))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := repository.CreateAlertInstance(ctx, domain.AlertInstance{RuleID: rule.ID, ServerID: server.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateAlertInstance(ctx, domain.AlertInstance{RuleID: rule.ID, ServerID: server.ID}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Fatalf("duplicate rule/server instance error = %v", err)
	}
	originalThreshold := *rule.Threshold
	eventInput := alertTestEvent(rule, instance.ID,
		"snapshot:incident-1:pending", domain.AlertEventPendingStarted, domain.AlertStateOK, domain.AlertStatePending)
	wrongRevision := eventInput
	wrongRevision.EventKey = "snapshot:wrong-revision"
	wrongRevision.RuleRevision++
	if _, err := repository.AppendAlertEvent(ctx, wrongRevision); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("wrong snapshot revision error = %v", err)
	}
	event, err := repository.AppendAlertEvent(ctx, eventInput)
	if err != nil {
		t.Fatal(err)
	}
	newThreshold := 95.0
	rule.Threshold = &newThreshold
	rule.Severity = domain.AlertSeverityCritical
	updated, err := repository.UpdateAlertRuleDefinition(ctx, rule)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision != 2 {
		t.Fatalf("updated revision = %d", updated.Revision)
	}
	stored, err := repository.getAlertTransitionEvent(ctx, event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.RuleRevision != 1 || stored.Threshold == nil || *stored.Threshold != originalThreshold ||
		stored.Metric != domain.AlertMetricCPUUsagePercent || stored.Operator == nil ||
		*stored.Operator != domain.AlertOperatorGreaterThanOrEqual || stored.Severity != domain.AlertSeverityWarning {
		t.Fatalf("event snapshot changed after rule update: %+v", stored)
	}
	if _, err := repository.db.ExecContext(ctx, `DELETE FROM alert_rule_definitions WHERE id=?`, rule.ID); err != nil {
		t.Fatal(err)
	}
	stored, err = repository.getAlertTransitionEvent(ctx, event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.RuleID != nil || stored.InstanceID != nil || stored.Threshold == nil ||
		*stored.Threshold != originalThreshold || stored.RuleRevision != 1 {
		t.Fatalf("event history did not survive future rule deletion semantics: %+v", stored)
	}
}

func TestAlertEventTransitionValidationAtStoreBoundary(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "event-transition-server")
	rule, _ := repository.CreateAlertRuleDefinition(ctx, alertTestRule(server.ID))
	breach := time.Now().UTC()
	instance, _ := repository.CreateAlertInstance(ctx, domain.AlertInstance{
		RuleID: rule.ID, ServerID: server.ID, State: domain.AlertStatePending, FirstBreachAt: &breach,
	})
	pendingCleared := alertTestEvent(rule, instance.ID, "incident-1:pending-cleared",
		domain.AlertEventPendingCleared, domain.AlertStatePending, domain.AlertStateOK)
	if _, err := repository.AppendAlertEvent(ctx, pendingCleared); err != nil {
		t.Fatalf("append PENDING_CLEARED: %v", err)
	}
	invalid := []domain.AlertEvent{
		alertTestEvent(rule, instance.ID, "invalid:firing", domain.AlertEventFiringStarted, domain.AlertStateOK, domain.AlertStateResolved),
		alertTestEvent(rule, instance.ID, "invalid:resolved", domain.AlertEventResolved, domain.AlertStatePending, domain.AlertStateResolved),
		alertTestEvent(rule, instance.ID, "invalid:cleared", domain.AlertEventPendingCleared, domain.AlertStateFiring, domain.AlertStateOK),
	}
	for _, event := range invalid {
		if _, err := repository.AppendAlertEvent(ctx, event); err == nil {
			t.Fatalf("invalid transition accepted: %+v", event)
		}
	}
}

func TestAlertInstanceOptimisticConcurrencyAndTimestampValidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "instance-invariants-server")
	rule, _ := repository.CreateAlertRuleDefinition(ctx, alertTestRule(server.ID))
	for _, invalid := range []domain.AlertInstance{
		{RuleID: rule.ID, ServerID: server.ID, State: domain.AlertStatePending},
		{RuleID: rule.ID, ServerID: server.ID, State: domain.AlertStateFiring},
		{RuleID: rule.ID, ServerID: server.ID, State: domain.AlertStateResolved},
	} {
		if _, err := repository.CreateAlertInstance(ctx, invalid); err == nil {
			t.Fatalf("invalid instance accepted: %+v", invalid)
		}
	}
	instance, err := repository.CreateAlertInstance(ctx, domain.AlertInstance{RuleID: rule.ID, ServerID: server.ID})
	if err != nil {
		t.Fatal(err)
	}
	stale := instance
	breach := time.Now().UTC()
	instance.State = domain.AlertStatePending
	instance.FirstBreachAt = &breach
	updated, err := repository.UpdateAlertInstanceState(ctx, instance)
	if err != nil {
		t.Fatal(err)
	}
	stale.State = domain.AlertStatePending
	stale.FirstBreachAt = &breach
	if _, err := repository.UpdateAlertInstanceState(ctx, stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale instance update error = %v", err)
	}
	invalidUpdate := updated
	invalidUpdate.State = domain.AlertStateFiring
	invalidUpdate.FiringAt = nil
	if _, err := repository.UpdateAlertInstanceState(ctx, invalidUpdate); err == nil {
		t.Fatal("FIRING without firing_at was accepted")
	}
	loaded, err := repository.GetAlertInstance(ctx, updated.ID)
	if err != nil || loaded.State != domain.AlertStatePending || loaded.Revision != updated.Revision {
		t.Fatalf("invalid update changed persisted instance: %+v, err=%v", loaded, err)
	}
	sampleID := int64(1)
	if _, err := repository.UpdateAlertInstanceEvaluationCursor(ctx, loaded.ID, loaded.Revision, &sampleID, nil, nil); err == nil || !strings.Contains(err.Error(), "requires last_evaluated_at") {
		t.Fatalf("sample without evaluation timestamp error = %v", err)
	}
}

func TestAlertInstanceCursorRejectsAnotherServersSample(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "cursor-server")
	other := createAlertTestServer(t, repository, "cursor-other")
	rule, _ := repository.CreateAlertRuleDefinition(ctx, alertTestRule(server.ID))
	instance, _ := repository.CreateAlertInstance(ctx, domain.AlertInstance{RuleID: rule.ID, ServerID: server.ID})
	sample := domain.MetricSample{ServerID: other.ID, Timestamp: time.Now().UTC(), MemoryTotal: 1}
	if err := repository.InsertMetricSample(ctx, sample); err != nil {
		t.Fatal(err)
	}
	if err := repository.db.QueryRowContext(ctx, `SELECT id FROM metrics_samples WHERE server_id=?`, other.ID).Scan(&sample.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.UpdateAlertInstanceEvaluationCursor(ctx, instance.ID, instance.Revision, &sample.ID, &sample.Timestamp, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-server cursor error = %v, want ErrConflict", err)
	}
	otherRuleInput := alertTestRule(other.ID)
	otherRuleInput.Name = "Other server high CPU"
	otherRule, err := repository.CreateAlertRuleDefinition(ctx, otherRuleInput)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateAlertInstance(ctx, domain.AlertInstance{
		RuleID: otherRule.ID, ServerID: server.ID,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "does not match") {
		t.Fatalf("cross-server rule instance error = %v", err)
	}
	if _, err := repository.CreateAlertInstance(ctx, domain.AlertInstance{
		RuleID: rule.ID, ServerID: server.ID, LastEvaluatedSampleID: &sample.ID, LastEvaluatedAt: &sample.Timestamp,
	}); err == nil || !strings.Contains(err.Error(), "another server") {
		t.Fatalf("cross-server initial cursor error = %v", err)
	}
}
