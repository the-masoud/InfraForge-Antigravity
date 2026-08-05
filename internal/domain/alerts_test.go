package domain

import (
	"math"
	"strings"
	"testing"
	"time"
)

func alertOperatorPointer(value AlertOperator) *AlertOperator { return &value }
func alertFloatPointer(value float64) *float64                { return &value }

func validAlertRule() AlertRule {
	return AlertRule{
		Name: "High CPU", TargetType: "server", ServerID: 1,
		Metric: AlertMetricCPUUsagePercent, Operator: alertOperatorPointer(AlertOperatorGreaterThanOrEqual),
		Threshold: alertFloatPointer(85), RecoveryThreshold: alertFloatPointer(75), DurationSeconds: 300,
		RecoveryDurationSeconds: 120, Severity: AlertSeverityWarning, Enabled: true,
	}
}

func TestAlertTypedValues(t *testing.T) {
	metrics := []AlertMetric{
		AlertMetricCPUUsagePercent, AlertMetricMemoryUsagePercent, AlertMetricDiskUsagePercent,
		AlertMetricLoad1M, AlertMetricSSHLatencyMS, AlertMetricFailedServiceCount,
		AlertMetricServerOffline, AlertMetricNoMonitoringData,
	}
	for _, metric := range metrics {
		if !ValidAlertMetric(metric) {
			t.Errorf("metric %q should be valid", metric)
		}
	}
	if ValidAlertMetric("unknown") || IsNumericAlertMetric(AlertMetricServerOffline) ||
		IsConditionAlertMetric(AlertMetricCPUUsagePercent) {
		t.Fatal("metric classification accepted an invalid value")
	}
	operators := []AlertOperator{
		AlertOperatorGreaterThan, AlertOperatorGreaterThanOrEqual, AlertOperatorLessThan,
		AlertOperatorLessThanOrEqual, AlertOperatorEqual,
	}
	for _, operator := range operators {
		if !ValidAlertOperator(operator) {
			t.Errorf("operator %q should be valid", operator)
		}
	}
	if ValidAlertOperator("contains") {
		t.Fatal("unknown operator should be invalid")
	}
}

func TestNumericAlertRulesRequireOperatorAndThreshold(t *testing.T) {
	metrics := []AlertMetric{
		AlertMetricCPUUsagePercent, AlertMetricMemoryUsagePercent, AlertMetricDiskUsagePercent,
		AlertMetricLoad1M, AlertMetricSSHLatencyMS, AlertMetricFailedServiceCount,
	}
	for _, metric := range metrics {
		t.Run(string(metric), func(t *testing.T) {
			rule := validAlertRule()
			rule.Metric = metric
			rule.Threshold = alertFloatPointer(1)
			rule.RecoveryThreshold = nil
			if err := ValidateAlertRule(rule); err != nil {
				t.Fatalf("valid numeric rule: %v", err)
			}
			rule.Operator = nil
			if err := ValidateAlertRule(rule); err == nil || !strings.Contains(err.Error(), "operator is required") {
				t.Fatalf("missing operator error = %v", err)
			}
			rule.Operator = alertOperatorPointer(AlertOperatorGreaterThan)
			rule.Threshold = nil
			if err := ValidateAlertRule(rule); err == nil || !strings.Contains(err.Error(), "threshold is required") {
				t.Fatalf("missing threshold error = %v", err)
			}
		})
	}
}

func TestAlertRuleRejectsUnknownTypedValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*AlertRule)
		match  string
	}{
		{"metric", func(rule *AlertRule) { rule.Metric = "unknown" }, "metric"},
		{"operator", func(rule *AlertRule) { rule.Operator = alertOperatorPointer("contains") }, "operator"},
		{"severity", func(rule *AlertRule) { rule.Severity = "urgent" }, "severity"},
		{"name", func(rule *AlertRule) { rule.Name = " " }, "name"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule := validAlertRule()
			test.mutate(&rule)
			if err := ValidateAlertRule(rule); err == nil || !strings.Contains(err.Error(), test.match) {
				t.Fatalf("error = %v, want %q", err, test.match)
			}
		})
	}
}

func TestConditionAlertRulesRejectNumericFields(t *testing.T) {
	for _, metric := range []AlertMetric{AlertMetricServerOffline, AlertMetricNoMonitoringData} {
		t.Run(string(metric), func(t *testing.T) {
			rule := validAlertRule()
			rule.Metric = metric
			rule.Operator = nil
			rule.Threshold = nil
			rule.RecoveryThreshold = nil
			if err := ValidateAlertRule(rule); err != nil {
				t.Fatalf("valid condition rule: %v", err)
			}
			for _, test := range []struct {
				name   string
				mutate func(*AlertRule)
				match  string
			}{
				{"operator", func(value *AlertRule) { value.Operator = alertOperatorPointer(AlertOperatorEqual) }, "operator must be null"},
				{"threshold", func(value *AlertRule) { value.Threshold = alertFloatPointer(1) }, "threshold must be null"},
				{"recovery", func(value *AlertRule) { value.RecoveryThreshold = alertFloatPointer(0) }, "recovery_threshold must be null"},
			} {
				t.Run(test.name, func(t *testing.T) {
					invalid := rule
					test.mutate(&invalid)
					if err := ValidateAlertRule(invalid); err == nil || !strings.Contains(err.Error(), test.match) {
						t.Fatalf("error = %v, want %q", err, test.match)
					}
				})
			}
		})
	}
}

func TestAlertRuleNumericBoundariesAndDurations(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*AlertRule)
		match  string
	}{
		{"percentage zero", func(rule *AlertRule) { rule.Threshold = alertFloatPointer(0) }, ""},
		{"percentage one hundred", func(rule *AlertRule) { rule.Threshold = alertFloatPointer(100) }, ""},
		{"percentage negative", func(rule *AlertRule) { rule.Threshold = alertFloatPointer(-1) }, "between 0 and 100"},
		{"percentage above", func(rule *AlertRule) { rule.Threshold = alertFloatPointer(100.01) }, "between 0 and 100"},
		{"nan", func(rule *AlertRule) { rule.Threshold = alertFloatPointer(math.NaN()) }, "finite"},
		{"infinity", func(rule *AlertRule) { rule.Threshold = alertFloatPointer(math.Inf(1)) }, "finite"},
		{"negative duration", func(rule *AlertRule) { rule.DurationSeconds = -1 }, "duration_seconds"},
		{"excessive duration", func(rule *AlertRule) { rule.DurationSeconds = 30*24*60*60 + 1 }, "duration_seconds"},
		{"negative recovery duration", func(rule *AlertRule) { rule.RecoveryDurationSeconds = -1 }, "recovery_duration_seconds"},
		{"fractional service count", func(rule *AlertRule) {
			rule.Metric = AlertMetricFailedServiceCount
			rule.Threshold = alertFloatPointer(1.5)
			rule.RecoveryThreshold = nil
		}, "whole number"},
		{"negative service count", func(rule *AlertRule) {
			rule.Metric = AlertMetricFailedServiceCount
			rule.Threshold = alertFloatPointer(-1)
			rule.RecoveryThreshold = nil
		}, "between 0"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule := validAlertRule()
			rule.RecoveryThreshold = nil
			test.mutate(&rule)
			err := ValidateAlertRule(rule)
			if test.match == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if test.match != "" && (err == nil || !strings.Contains(err.Error(), test.match)) {
				t.Fatalf("error = %v, want %q", err, test.match)
			}
		})
	}
}

func TestAlertRecoveryThresholdSemantics(t *testing.T) {
	tests := []struct {
		name     string
		operator AlertOperator
		firing   float64
		recovery float64
		valid    bool
	}{
		{"valid high", AlertOperatorGreaterThan, 80, 79.9, true},
		{"invalid high equal boundary", AlertOperatorGreaterThanOrEqual, 80, 80, false},
		{"invalid high above", AlertOperatorGreaterThan, 80, 81, false},
		{"valid low", AlertOperatorLessThanOrEqual, 20, 20.1, true},
		{"invalid low equal boundary", AlertOperatorLessThan, 20, 20, false},
		{"invalid low below", AlertOperatorLessThan, 20, 19, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule := validAlertRule()
			rule.Operator = alertOperatorPointer(test.operator)
			rule.Threshold = alertFloatPointer(test.firing)
			rule.RecoveryThreshold = alertFloatPointer(test.recovery)
			err := ValidateAlertRule(rule)
			if test.valid && err != nil || !test.valid && err == nil {
				t.Fatalf("validation error = %v, valid=%v", err, test.valid)
			}
		})
	}
	rule := validAlertRule()
	rule.Operator = alertOperatorPointer(AlertOperatorEqual)
	rule.RecoveryThreshold = nil
	if err := ValidateAlertRule(rule); err != nil {
		t.Fatalf("equal without recovery: %v", err)
	}
	rule.RecoveryThreshold = alertFloatPointer(75)
	if err := ValidateAlertRule(rule); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("equal recovery error = %v", err)
	}
}

func validAlertEvent(eventType AlertEventType, from, to AlertState) AlertEvent {
	rule := validAlertRule()
	instanceID, ruleID, serverID := int64(1), int64(2), int64(3)
	return AlertEvent{
		EventKey: "incident-1:transition-1", InstanceID: &instanceID, RuleID: &ruleID, ServerID: &serverID,
		Type: eventType, FromState: &from, ToState: to, RuleRevision: 1,
		Metric: rule.Metric, Operator: rule.Operator, Threshold: rule.Threshold,
		RecoveryThreshold: rule.RecoveryThreshold, DurationSeconds: rule.DurationSeconds,
		RecoveryDurationSeconds: rule.RecoveryDurationSeconds, Severity: rule.Severity,
	}
}

func TestAlertEventTransitionConsistency(t *testing.T) {
	valid := []AlertEvent{
		validAlertEvent(AlertEventPendingStarted, AlertStateOK, AlertStatePending),
		validAlertEvent(AlertEventPendingStarted, AlertStateResolved, AlertStatePending),
		validAlertEvent(AlertEventPendingCleared, AlertStatePending, AlertStateOK),
		validAlertEvent(AlertEventFiringStarted, AlertStatePending, AlertStateFiring),
		validAlertEvent(AlertEventResolved, AlertStateFiring, AlertStateResolved),
	}
	immediate := validAlertEvent(AlertEventFiringStarted, AlertStateOK, AlertStateFiring)
	immediate.DurationSeconds = 0
	valid = append(valid, immediate)
	for _, event := range valid {
		if err := ValidateAlertEvent(event); err != nil {
			t.Errorf("valid %s %s->%s: %v", event.Type, *event.FromState, event.ToState, err)
		}
	}
	invalid := []AlertEvent{
		validAlertEvent(AlertEventFiringStarted, AlertStateOK, AlertStateResolved),
		validAlertEvent(AlertEventResolved, AlertStatePending, AlertStateResolved),
		validAlertEvent(AlertEventPendingCleared, AlertStateFiring, AlertStateOK),
		validAlertEvent(AlertEventPendingStarted, AlertStateOK, AlertStateOK),
		validAlertEvent(AlertEventFiringStarted, AlertStateOK, AlertStateFiring),
	}
	for _, event := range invalid {
		if err := ValidateAlertEvent(event); err == nil {
			t.Errorf("invalid %s %s->%s accepted", event.Type, *event.FromState, event.ToState)
		}
	}
}

func TestAlertEventIdentityValidation(t *testing.T) {
	event := validAlertEvent(AlertEventPendingStarted, AlertStateOK, AlertStatePending)
	event.EventKey = ""
	if err := ValidateAlertEvent(event); err == nil || !strings.Contains(err.Error(), "event key") {
		t.Fatalf("empty key error = %v", err)
	}
	event.EventKey = strings.Repeat("x", 201)
	if err := ValidateAlertEvent(event); err == nil || !strings.Contains(err.Error(), "event key") {
		t.Fatalf("oversized key error = %v", err)
	}
}

func TestConditionAlertEventSnapshotUsesNullNumericFields(t *testing.T) {
	event := validAlertEvent(AlertEventPendingStarted, AlertStateOK, AlertStatePending)
	event.Metric = AlertMetricNoMonitoringData
	event.Operator = nil
	event.Threshold = nil
	event.RecoveryThreshold = nil
	if err := ValidateAlertEvent(event); err != nil {
		t.Fatalf("valid condition snapshot: %v", err)
	}
	event.Threshold = alertFloatPointer(1)
	if err := ValidateAlertEvent(event); err == nil || !strings.Contains(err.Error(), "threshold must be null") {
		t.Fatalf("condition snapshot threshold error = %v", err)
	}
}

func TestAlertInstancePersistenceInvariants(t *testing.T) {
	now := time.Now().UTC()
	tests := []struct {
		name     string
		instance AlertInstance
		valid    bool
	}{
		{"ok", AlertInstance{RuleID: 1, ServerID: 1, State: AlertStateOK}, true},
		{"pending", AlertInstance{RuleID: 1, ServerID: 1, State: AlertStatePending, FirstBreachAt: &now}, true},
		{"pending missing breach", AlertInstance{RuleID: 1, ServerID: 1, State: AlertStatePending}, false},
		{"firing missing timestamp", AlertInstance{RuleID: 1, ServerID: 1, State: AlertStateFiring}, false},
		{"resolved missing timestamp", AlertInstance{RuleID: 1, ServerID: 1, State: AlertStateResolved}, false},
		{"sample missing evaluation time", AlertInstance{RuleID: 1, ServerID: 1, State: AlertStateOK, LastEvaluatedSampleID: func() *int64 { value := int64(1); return &value }()}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateAlertInstance(test.instance)
			if test.valid && err != nil || !test.valid && err == nil {
				t.Fatalf("error = %v, valid=%v", err, test.valid)
			}
		})
	}
}

func TestAlertInstanceObservationWatermark(t *testing.T) {
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	base := AlertInstance{RuleID: 1, ServerID: 1, State: AlertStateOK}
	tests := []struct {
		name      string
		watermark *AlertObservationWatermark
		valid     bool
	}{
		{"legacy empty", nil, true},
		{"metrics", &AlertObservationWatermark{Source: AlertObservationMetricsSample, SourceID: 1, SourceAt: now}, true},
		{"monitoring", &AlertObservationWatermark{Source: AlertObservationMonitoringHistory, SourceID: 2, SourceAt: now}, true},
		{"unsupported", &AlertObservationWatermark{Source: "other", SourceID: 1, SourceAt: now}, false},
		{"invalid id", &AlertObservationWatermark{Source: AlertObservationMetricsSample, SourceID: 0, SourceAt: now}, false},
		{"zero timestamp", &AlertObservationWatermark{Source: AlertObservationMetricsSample, SourceID: 1}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			instance := base
			instance.LastObservation = test.watermark
			err := ValidateAlertInstance(instance)
			if (err == nil) != test.valid {
				t.Fatalf("ValidateAlertInstance() error = %v", err)
			}
		})
	}
}
