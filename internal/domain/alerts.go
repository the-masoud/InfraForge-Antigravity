package domain

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

type AlertMetric string

const (
	AlertMetricCPUUsagePercent    AlertMetric = "cpu_usage_percent"
	AlertMetricMemoryUsagePercent AlertMetric = "memory_usage_percent"
	AlertMetricDiskUsagePercent   AlertMetric = "disk_usage_percent"
	AlertMetricLoad1M             AlertMetric = "load_1m"
	AlertMetricSSHLatencyMS       AlertMetric = "ssh_latency_ms"
	AlertMetricFailedServiceCount AlertMetric = "failed_service_count"
	AlertMetricServerOffline      AlertMetric = "server_offline"
	AlertMetricNoMonitoringData   AlertMetric = "no_monitoring_data"
)

type AlertOperator string

const (
	AlertOperatorGreaterThan        AlertOperator = "greater_than"
	AlertOperatorGreaterThanOrEqual AlertOperator = "greater_than_or_equal"
	AlertOperatorLessThan           AlertOperator = "less_than"
	AlertOperatorLessThanOrEqual    AlertOperator = "less_than_or_equal"
	AlertOperatorEqual              AlertOperator = "equal"
)

type AlertSeverity string

const (
	AlertSeverityInfo     AlertSeverity = "info"
	AlertSeverityWarning  AlertSeverity = "warning"
	AlertSeverityCritical AlertSeverity = "critical"
)

type AlertState string

const (
	AlertStateOK       AlertState = "OK"
	AlertStatePending  AlertState = "PENDING"
	AlertStateFiring   AlertState = "FIRING"
	AlertStateResolved AlertState = "RESOLVED"
)

type AlertEventType string

type AlertObservationSource string

const (
	AlertObservationMetricsSample     AlertObservationSource = "metrics_sample"
	AlertObservationMonitoringHistory AlertObservationSource = "monitoring_history"
)

type AlertObservationWatermark struct {
	Source   AlertObservationSource
	SourceID int64
	SourceAt time.Time
}

const (
	AlertEventPendingStarted AlertEventType = "PENDING_STARTED"
	AlertEventPendingCleared AlertEventType = "PENDING_CLEARED"
	AlertEventFiringStarted  AlertEventType = "FIRING_STARTED"
	AlertEventResolved       AlertEventType = "RESOLVED"
)

type AlertRule struct {
	ID                      int64          `json:"id"`
	Name                    string         `json:"name"`
	TargetType              string         `json:"targetType"`
	ServerID                int64          `json:"serverId"`
	Metric                  AlertMetric    `json:"metric"`
	Operator                *AlertOperator `json:"operator,omitempty"`
	Threshold               *float64       `json:"threshold,omitempty"`
	RecoveryThreshold       *float64       `json:"recoveryThreshold,omitempty"`
	DurationSeconds         int64          `json:"durationSeconds"`
	RecoveryDurationSeconds int64          `json:"recoveryDurationSeconds"`
	Severity                AlertSeverity  `json:"severity"`
	Enabled                 bool           `json:"enabled"`
	CreatedAt               time.Time      `json:"createdAt"`
	UpdatedAt               time.Time      `json:"updatedAt"`
	Revision                int64          `json:"revision"`
}

type AlertInstance struct {
	ID                    int64                      `json:"id"`
	RuleID                int64                      `json:"ruleId"`
	ServerID              int64                      `json:"serverId"`
	State                 AlertState                 `json:"state"`
	FirstBreachAt         *time.Time                 `json:"firstBreachAt,omitempty"`
	FiringAt              *time.Time                 `json:"firingAt,omitempty"`
	RecoveryStartedAt     *time.Time                 `json:"recoveryStartedAt,omitempty"`
	ResolvedAt            *time.Time                 `json:"resolvedAt,omitempty"`
	LastEvaluatedSampleID *int64                     `json:"lastEvaluatedSampleId,omitempty"`
	LastEvaluatedAt       *time.Time                 `json:"lastEvaluatedAt,omitempty"`
	LastObservedValue     *float64                   `json:"lastObservedValue,omitempty"`
	LastObservation       *AlertObservationWatermark `json:"-"`
	CreatedAt             time.Time                  `json:"createdAt"`
	UpdatedAt             time.Time                  `json:"updatedAt"`
	Revision              int64                      `json:"revision"`
}

type AlertEvent struct {
	ID                      int64          `json:"id"`
	EventKey                string         `json:"eventKey"`
	InstanceID              *int64         `json:"instanceId,omitempty"`
	RuleID                  *int64         `json:"ruleId,omitempty"`
	ServerID                *int64         `json:"serverId,omitempty"`
	Type                    AlertEventType `json:"type"`
	FromState               *AlertState    `json:"fromState,omitempty"`
	ToState                 AlertState     `json:"toState"`
	SampleID                *int64         `json:"sampleId,omitempty"`
	ObservedValue           *float64       `json:"observedValue,omitempty"`
	RuleRevision            int64          `json:"ruleRevision"`
	Metric                  AlertMetric    `json:"metric"`
	Operator                *AlertOperator `json:"operator,omitempty"`
	Threshold               *float64       `json:"threshold,omitempty"`
	RecoveryThreshold       *float64       `json:"recoveryThreshold,omitempty"`
	DurationSeconds         int64          `json:"durationSeconds"`
	RecoveryDurationSeconds int64          `json:"recoveryDurationSeconds"`
	Severity                AlertSeverity  `json:"severity"`
	Summary                 string         `json:"summary"`
	CorrelationID           string         `json:"correlationId,omitempty"`
	ActorType               string         `json:"actorType"`
	ActorID                 *int64         `json:"actorId,omitempty"`
	OccurredAt              time.Time      `json:"occurredAt"`
	CreatedAt               time.Time      `json:"createdAt"`
}

const maxAlertDurationSeconds int64 = 30 * 24 * 60 * 60

func ValidAlertMetric(value AlertMetric) bool {
	switch value {
	case AlertMetricCPUUsagePercent, AlertMetricMemoryUsagePercent, AlertMetricDiskUsagePercent,
		AlertMetricLoad1M, AlertMetricSSHLatencyMS, AlertMetricFailedServiceCount,
		AlertMetricServerOffline, AlertMetricNoMonitoringData:
		return true
	default:
		return false
	}
}

func ValidAlertOperator(value AlertOperator) bool {
	switch value {
	case AlertOperatorGreaterThan, AlertOperatorGreaterThanOrEqual, AlertOperatorLessThan,
		AlertOperatorLessThanOrEqual, AlertOperatorEqual:
		return true
	default:
		return false
	}
}

func ValidAlertSeverity(value AlertSeverity) bool {
	return value == AlertSeverityInfo || value == AlertSeverityWarning || value == AlertSeverityCritical
}

func ValidAlertState(value AlertState) bool {
	return value == AlertStateOK || value == AlertStatePending || value == AlertStateFiring || value == AlertStateResolved
}

func ValidAlertEventType(value AlertEventType) bool {
	return value == AlertEventPendingStarted || value == AlertEventPendingCleared ||
		value == AlertEventFiringStarted || value == AlertEventResolved
}

func IsNumericAlertMetric(value AlertMetric) bool {
	switch value {
	case AlertMetricCPUUsagePercent, AlertMetricMemoryUsagePercent, AlertMetricDiskUsagePercent,
		AlertMetricLoad1M, AlertMetricSSHLatencyMS, AlertMetricFailedServiceCount:
		return true
	default:
		return false
	}
}

func IsConditionAlertMetric(value AlertMetric) bool {
	return value == AlertMetricServerOffline || value == AlertMetricNoMonitoringData
}

func ValidateAlertRule(rule AlertRule) error {
	if name := strings.TrimSpace(rule.Name); name == "" || len(name) > 200 {
		return errors.New("alert rule name must contain 1 to 200 characters")
	}
	if rule.TargetType != "" && rule.TargetType != "server" {
		return errors.New("alert rule target_type must be server")
	}
	if rule.ServerID < 1 {
		return errors.New("alert rule server_id must be positive")
	}
	if !ValidAlertMetric(rule.Metric) {
		return fmt.Errorf("alert rule metric %q is invalid", rule.Metric)
	}
	if !ValidAlertSeverity(rule.Severity) {
		return fmt.Errorf("alert rule severity %q is invalid", rule.Severity)
	}
	if rule.DurationSeconds < 0 || rule.DurationSeconds > maxAlertDurationSeconds {
		return fmt.Errorf("alert rule duration_seconds must be between 0 and %d", maxAlertDurationSeconds)
	}
	if rule.RecoveryDurationSeconds < 0 || rule.RecoveryDurationSeconds > maxAlertDurationSeconds {
		return fmt.Errorf("alert rule recovery_duration_seconds must be between 0 and %d", maxAlertDurationSeconds)
	}
	if IsConditionAlertMetric(rule.Metric) {
		if rule.Operator != nil {
			return fmt.Errorf("alert rule operator must be null for condition metric %s", rule.Metric)
		}
		if rule.Threshold != nil {
			return fmt.Errorf("alert rule threshold must be null for condition metric %s", rule.Metric)
		}
		if rule.RecoveryThreshold != nil {
			return fmt.Errorf("alert rule recovery_threshold must be null for condition metric %s", rule.Metric)
		}
		return nil
	}
	if rule.Operator == nil {
		return fmt.Errorf("alert rule operator is required for numeric metric %s", rule.Metric)
	}
	if !ValidAlertOperator(*rule.Operator) {
		return fmt.Errorf("alert rule operator %q is invalid", *rule.Operator)
	}
	if rule.Threshold == nil {
		return fmt.Errorf("alert rule threshold is required for numeric metric %s", rule.Metric)
	}
	if err := validateAlertThreshold(rule.Metric, *rule.Threshold, "threshold"); err != nil {
		return err
	}
	if rule.RecoveryThreshold != nil {
		// Equal has no direction from which to define hysteresis, so recovery
		// thresholds are deliberately unsupported for equal rules.
		if *rule.Operator == AlertOperatorEqual {
			return errors.New("alert rule recovery_threshold is not supported for the equal operator")
		}
		if err := validateAlertThreshold(rule.Metric, *rule.RecoveryThreshold, "recovery_threshold"); err != nil {
			return err
		}
		if err := validateRecoveryThreshold(*rule.Operator, *rule.Threshold, *rule.RecoveryThreshold); err != nil {
			return err
		}
	}
	return nil
}

func validateAlertThreshold(metric AlertMetric, value float64, field string) error {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return fmt.Errorf("alert rule %s must be finite", field)
	}
	switch metric {
	case AlertMetricCPUUsagePercent, AlertMetricMemoryUsagePercent, AlertMetricDiskUsagePercent:
		if value < 0 || value > 100 {
			return fmt.Errorf("alert rule %s for %s must be between 0 and 100", field, metric)
		}
	case AlertMetricLoad1M, AlertMetricSSHLatencyMS, AlertMetricFailedServiceCount:
		if value < 0 || value > 1_000_000_000 {
			return fmt.Errorf("alert rule %s for %s must be between 0 and 1000000000", field, metric)
		}
		if metric == AlertMetricFailedServiceCount && value != math.Trunc(value) {
			return fmt.Errorf("alert rule %s for %s must be a whole number", field, metric)
		}
	}
	return nil
}

func validateRecoveryThreshold(operator AlertOperator, firing, recovery float64) error {
	switch operator {
	case AlertOperatorGreaterThan, AlertOperatorGreaterThanOrEqual:
		if recovery >= firing {
			return errors.New("alert rule recovery_threshold must be below threshold for a greater-than operator")
		}
	case AlertOperatorLessThan, AlertOperatorLessThanOrEqual:
		if recovery <= firing {
			return errors.New("alert rule recovery_threshold must be above threshold for a less-than operator")
		}
	}
	return nil
}

// ValidateAlertInstance enforces only persistence invariants. It deliberately
// allows timestamps from a completed incident to remain while a future incident begins.
func ValidateAlertInstance(instance AlertInstance) error {
	if instance.RuleID < 1 || instance.ServerID < 1 {
		return errors.New("alert instance rule_id and server_id must be positive")
	}
	if !ValidAlertState(instance.State) {
		return fmt.Errorf("alert instance state %q is invalid", instance.State)
	}
	if instance.State == AlertStatePending && instance.FirstBreachAt == nil {
		return errors.New("alert instance PENDING state requires first_breach_at")
	}
	if instance.State == AlertStateFiring && instance.FiringAt == nil {
		return errors.New("alert instance FIRING state requires firing_at")
	}
	if instance.State == AlertStateResolved && instance.ResolvedAt == nil {
		return errors.New("alert instance RESOLVED state requires resolved_at")
	}
	if instance.LastEvaluatedSampleID != nil && instance.LastEvaluatedAt == nil {
		return errors.New("alert instance last_evaluated_sample_id requires last_evaluated_at")
	}
	if instance.LastObservedValue != nil && (math.IsNaN(*instance.LastObservedValue) || math.IsInf(*instance.LastObservedValue, 0)) {
		return errors.New("alert instance last_observed_value must be finite")
	}
	if instance.LastObservation != nil {
		watermark := instance.LastObservation
		if watermark.Source != AlertObservationMetricsSample && watermark.Source != AlertObservationMonitoringHistory {
			return fmt.Errorf("alert instance observation watermark source %q is invalid", watermark.Source)
		}
		if watermark.SourceID < 1 {
			return errors.New("alert instance observation watermark source_id must be positive")
		}
		if watermark.SourceAt.IsZero() {
			return errors.New("alert instance observation watermark source_at is required")
		}
	}
	if instance.FirstBreachAt != nil && instance.FiringAt != nil && instance.FiringAt.Before(*instance.FirstBreachAt) {
		return errors.New("alert instance firing_at cannot precede first_breach_at")
	}
	if instance.FiringAt != nil && instance.ResolvedAt != nil && instance.ResolvedAt.Before(*instance.FiringAt) {
		return errors.New("alert instance resolved_at cannot precede firing_at")
	}
	return nil
}

func ExpectedAlertObservationSource(metric AlertMetric) (AlertObservationSource, bool) {
	if IsNumericAlertMetric(metric) || metric == AlertMetricNoMonitoringData {
		return AlertObservationMetricsSample, true
	}
	if metric == AlertMetricServerOffline {
		return AlertObservationMonitoringHistory, true
	}
	return "", false
}

func ValidateAlertEvent(event AlertEvent) error {
	if key := strings.TrimSpace(event.EventKey); key == "" || len(key) > 200 {
		return errors.New("alert event key must contain 1 to 200 characters")
	}
	if !ValidAlertEventType(event.Type) {
		return fmt.Errorf("alert event type %q is invalid", event.Type)
	}
	if event.InstanceID == nil || *event.InstanceID < 1 || event.RuleID == nil || *event.RuleID < 1 ||
		event.ServerID == nil || *event.ServerID < 1 {
		return errors.New("alert event instance_id, rule_id, and server_id must be positive")
	}
	if event.SampleID != nil && *event.SampleID < 1 {
		return errors.New("alert event sample_id must be positive")
	}
	if event.FromState == nil || !ValidAlertState(*event.FromState) || !ValidAlertState(event.ToState) {
		return errors.New("alert event from_state and to_state must be valid")
	}
	if *event.FromState == event.ToState {
		return errors.New("alert event states must describe a transition")
	}
	if event.RuleRevision < 1 {
		return errors.New("alert event rule_revision must be positive")
	}
	snapshot := AlertRule{
		Name: "event snapshot", TargetType: "server", ServerID: 1, Metric: event.Metric,
		Operator: event.Operator, Threshold: event.Threshold, RecoveryThreshold: event.RecoveryThreshold,
		DurationSeconds: event.DurationSeconds, RecoveryDurationSeconds: event.RecoveryDurationSeconds,
		Severity: event.Severity,
	}
	if err := ValidateAlertRule(snapshot); err != nil {
		return fmt.Errorf("alert event rule snapshot is invalid: %w", err)
	}
	validTransition := false
	switch event.Type {
	case AlertEventPendingStarted:
		validTransition = (*event.FromState == AlertStateOK || *event.FromState == AlertStateResolved) && event.ToState == AlertStatePending
	case AlertEventPendingCleared:
		validTransition = *event.FromState == AlertStatePending && event.ToState == AlertStateOK
	case AlertEventFiringStarted:
		validTransition = *event.FromState == AlertStatePending && event.ToState == AlertStateFiring ||
			*event.FromState == AlertStateOK && event.ToState == AlertStateFiring && event.DurationSeconds == 0
	case AlertEventResolved:
		validTransition = *event.FromState == AlertStateFiring && event.ToState == AlertStateResolved
	}
	if !validTransition {
		return fmt.Errorf("alert event %s transition from %s to %s is invalid", event.Type, *event.FromState, event.ToState)
	}
	if event.ObservedValue != nil && (math.IsNaN(*event.ObservedValue) || math.IsInf(*event.ObservedValue, 0)) {
		return errors.New("alert event observed_value must be finite")
	}
	if len(event.Summary) > 500 || len(event.CorrelationID) > 200 || len(event.ActorType) > 30 {
		return errors.New("alert event metadata exceeds its bounded length")
	}
	return nil
}
