package alerts

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

var evaluationTime = time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC)

func operatorPointer(value domain.AlertOperator) *domain.AlertOperator { return &value }
func floatPointer(value float64) *float64                              { return &value }
func boolPointer(value bool) *bool                                     { return &value }

func numericRule(operator domain.AlertOperator, threshold float64) domain.AlertRule {
	return domain.AlertRule{
		ID: 10, Name: "CPU alert", TargetType: "server", ServerID: 20,
		Metric: domain.AlertMetricCPUUsagePercent, Operator: operatorPointer(operator),
		Threshold: floatPointer(threshold), Severity: domain.AlertSeverityWarning,
		Enabled: true, Revision: 3,
	}
}

func conditionRule(metric domain.AlertMetric) domain.AlertRule {
	return domain.AlertRule{
		ID: 10, Name: "Condition alert", TargetType: "server", ServerID: 20,
		Metric: metric, Severity: domain.AlertSeverityCritical, Enabled: true, Revision: 3,
	}
}

func alertInstance(state domain.AlertState) domain.AlertInstance {
	instance := domain.AlertInstance{
		ID: 30, RuleID: 10, ServerID: 20, State: state, Revision: 4,
	}
	switch state {
	case domain.AlertStatePending:
		instance.FirstBreachAt = timePointer(evaluationTime.Add(-time.Minute))
	case domain.AlertStateFiring:
		instance.FirstBreachAt = timePointer(evaluationTime.Add(-2 * time.Minute))
		instance.FiringAt = timePointer(evaluationTime.Add(-time.Minute))
	case domain.AlertStateResolved:
		instance.FirstBreachAt = timePointer(evaluationTime.Add(-3 * time.Minute))
		instance.FiringAt = timePointer(evaluationTime.Add(-2 * time.Minute))
		instance.ResolvedAt = timePointer(evaluationTime.Add(-time.Minute))
	}
	return instance
}

func numericObservation(value float64) Observation {
	return Observation{
		Status: ObservationValid, Identity: "sample:101",
		ObservedAt: evaluationTime.Add(-10 * time.Second), ExpiresAt: evaluationTime.Add(time.Minute),
		Value: floatPointer(value),
	}
}

func conditionObservation(value bool) Observation {
	return Observation{
		Status: ObservationValid, Identity: "condition:101",
		ObservedAt: evaluationTime.Add(-10 * time.Second), ExpiresAt: evaluationTime.Add(time.Minute),
		Condition: boolPointer(value),
	}
}

func evaluateForTest(t *testing.T, rule domain.AlertRule, instance domain.AlertInstance, observation Observation, now time.Time) EvaluationDecision {
	t.Helper()
	decision, err := Evaluate(rule, instance, observation, now)
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	return decision
}

func TestNumericOperatorsAndBoundaries(t *testing.T) {
	tests := []struct {
		name     string
		operator domain.AlertOperator
		value    float64
		breached bool
	}{
		{"greater below", domain.AlertOperatorGreaterThan, 9, false},
		{"greater boundary", domain.AlertOperatorGreaterThan, 10, false},
		{"greater above", domain.AlertOperatorGreaterThan, 11, true},
		{"greater equal below", domain.AlertOperatorGreaterThanOrEqual, 9, false},
		{"greater equal boundary", domain.AlertOperatorGreaterThanOrEqual, 10, true},
		{"less below", domain.AlertOperatorLessThan, 9, true},
		{"less boundary", domain.AlertOperatorLessThan, 10, false},
		{"less above", domain.AlertOperatorLessThan, 11, false},
		{"less equal boundary", domain.AlertOperatorLessThanOrEqual, 10, true},
		{"less equal above", domain.AlertOperatorLessThanOrEqual, 11, false},
		{"equal boundary", domain.AlertOperatorEqual, 10, true},
		{"equal different", domain.AlertOperatorEqual, 10.1, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule := numericRule(test.operator, 10)
			decision := evaluateForTest(t, rule, alertInstance(domain.AlertStateOK), numericObservation(test.value), evaluationTime)
			if test.breached {
				if decision.NextState != domain.AlertStateFiring || decision.Reason != DecisionBreachFiring {
					t.Fatalf("decision = %+v, want immediate firing", decision)
				}
			} else if decision.NextState != domain.AlertStateOK || decision.Reason != DecisionHealthy {
				t.Fatalf("decision = %+v, want healthy OK", decision)
			}
		})
	}
}

func TestAllSupportedNumericMetrics(t *testing.T) {
	metrics := []domain.AlertMetric{
		domain.AlertMetricCPUUsagePercent,
		domain.AlertMetricMemoryUsagePercent,
		domain.AlertMetricDiskUsagePercent,
		domain.AlertMetricLoad1M,
		domain.AlertMetricSSHLatencyMS,
		domain.AlertMetricFailedServiceCount,
	}
	for _, metric := range metrics {
		t.Run(string(metric), func(t *testing.T) {
			rule := numericRule(domain.AlertOperatorGreaterThanOrEqual, 1)
			rule.Metric = metric
			decision := evaluateForTest(t, rule, alertInstance(domain.AlertStateOK), numericObservation(1), evaluationTime)
			if decision.NextState != domain.AlertStateFiring {
				t.Fatalf("metric %s decision = %+v", metric, decision)
			}
		})
	}
}

func TestConditionMetrics(t *testing.T) {
	for _, metric := range []domain.AlertMetric{domain.AlertMetricServerOffline, domain.AlertMetricNoMonitoringData} {
		t.Run(string(metric)+" breached", func(t *testing.T) {
			decision := evaluateForTest(t, conditionRule(metric), alertInstance(domain.AlertStateOK), conditionObservation(true), evaluationTime)
			if decision.NextState != domain.AlertStateFiring || decision.ObservedValue != nil {
				t.Fatalf("condition breach decision = %+v", decision)
			}
		})
		t.Run(string(metric)+" recovered", func(t *testing.T) {
			decision := evaluateForTest(t, conditionRule(metric), alertInstance(domain.AlertStateOK), conditionObservation(false), evaluationTime)
			if decision.NextState != domain.AlertStateOK || decision.Reason != DecisionHealthy {
				t.Fatalf("condition recovery decision = %+v", decision)
			}
		})
	}
}

func TestVerifiedDerivedAbsenceEvaluation(t *testing.T) {
	evidence, err := NewDerivedAbsenceEvidence(20, evaluationTime, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	observation := Observation{Status: ObservationVerifiedAbsence, DerivedAbsence: &evidence}
	decision := evaluateForTest(t, conditionRule(domain.AlertMetricNoMonitoringData),
		alertInstance(domain.AlertStateOK), observation, evaluationTime)
	if decision.NextState != domain.AlertStateFiring || decision.Reason != DecisionBreachFiring ||
		decision.ObservationIdentity != evidence.Identity || !decision.ObservationTimestamp.IsZero() {
		t.Fatalf("derived absence decision = %+v", decision)
	}

	for _, metric := range []domain.AlertMetric{domain.AlertMetricCPUUsagePercent, domain.AlertMetricServerOffline} {
		rule := conditionRule(metric)
		if metric == domain.AlertMetricCPUUsagePercent {
			rule = numericRule(domain.AlertOperatorGreaterThan, 80)
		}
		if _, err := Evaluate(rule, alertInstance(domain.AlertStateOK), observation, evaluationTime); err == nil {
			t.Fatalf("derived absence accepted for %s", metric)
		}
	}

	unknown := evaluateForTest(t, conditionRule(domain.AlertMetricNoMonitoringData),
		alertInstance(domain.AlertStateOK), Observation{Status: ObservationMissing}, evaluationTime)
	if unknown.NextState != domain.AlertStateOK || unknown.Transition != nil || unknown.Reason != DecisionObservationMissing {
		t.Fatalf("unverified absence decision = %+v", unknown)
	}
}

func TestDerivedAbsenceEvidenceValidation(t *testing.T) {
	evidence, err := NewDerivedAbsenceEvidence(20, evaluationTime, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	wantIdentity := "derived_absence:no_monitoring_data:20:2026-08-03T11:55:00Z"
	if evidence.Identity != wantIdentity {
		t.Fatalf("identity = %q, want %q", evidence.Identity, wantIdentity)
	}
	for _, mutate := range []func(*DerivedAbsenceEvidence){
		func(value *DerivedAbsenceEvidence) { value.Kind = "other" },
		func(value *DerivedAbsenceEvidence) { value.ServerID = 0 },
		func(value *DerivedAbsenceEvidence) { value.Cutoff = time.Time{} },
		func(value *DerivedAbsenceEvidence) { value.Cutoff = value.EvaluatedAt.Add(time.Second) },
		func(value *DerivedAbsenceEvidence) {
			value.Cutoff = value.EvaluatedAt.Add(-MaxDerivedAbsenceFreshness - time.Second)
		},
		func(value *DerivedAbsenceEvidence) { value.Identity = "derived_absence:forged" },
	} {
		invalid := evidence
		mutate(&invalid)
		if err := ValidateDerivedAbsenceEvidence(invalid); err == nil {
			t.Fatalf("invalid evidence accepted: %+v", invalid)
		}
	}
	nonUTC := evaluationTime.In(time.FixedZone("test-offset", 3*60*60+30*60))
	normalized, err := NewDerivedAbsenceEvidence(20, nonUTC, 5*time.Minute)
	if err != nil || normalized.Identity != wantIdentity || normalized.EvaluatedAt.Location() != time.UTC {
		t.Fatalf("UTC normalization = %+v err=%v", normalized, err)
	}
	if _, err := NewDerivedAbsenceEvidence(20, evaluationTime, 0); err == nil {
		t.Fatal("zero derived-absence freshness accepted")
	}
}

func TestZeroIsValidAndMissingAndInvalidAreUnknown(t *testing.T) {
	rule := numericRule(domain.AlertOperatorEqual, 0)
	zero := evaluateForTest(t, rule, alertInstance(domain.AlertStateOK), numericObservation(0), evaluationTime)
	if zero.NextState != domain.AlertStateFiring || zero.ObservedValue == nil || *zero.ObservedValue != 0 {
		t.Fatalf("valid zero decision = %+v", zero)
	}

	for _, test := range []struct {
		name        string
		observation Observation
		reason      DecisionReason
	}{
		{"missing", Observation{Status: ObservationMissing, Identity: "sample:missing"}, DecisionObservationMissing},
		{"invalid", Observation{Status: ObservationInvalid, Identity: "sample:invalid"}, DecisionObservationInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			instance := alertInstance(domain.AlertStateFiring)
			instance.RecoveryStartedAt = timePointer(evaluationTime.Add(-30 * time.Second))
			decision := evaluateForTest(t, rule, instance, test.observation, evaluationTime)
			if decision.NextState != domain.AlertStateFiring || decision.Reason != test.reason ||
				decision.ObservedValue != nil || decision.Transition != nil || decision.Lifecycle.RecoveryStartedAt != nil {
				t.Fatalf("unknown observation decision = %+v", decision)
			}
		})
	}
}

func TestMissingObservationPausesPendingDurationWithoutRecovering(t *testing.T) {
	rule := numericRule(domain.AlertOperatorGreaterThan, 80)
	rule.DurationSeconds = 60
	instance := alertInstance(domain.AlertStatePending)
	instance.LastEvaluatedAt = timePointer(evaluationTime.Add(-15 * time.Second))
	originalBreach := *instance.FirstBreachAt

	decision := evaluateForTest(t, rule, instance, Observation{Status: ObservationMissing}, evaluationTime)
	if decision.NextState != domain.AlertStatePending || decision.Reason != DecisionObservationMissing ||
		decision.Transition != nil || decision.Lifecycle.FirstBreachAt == nil ||
		!decision.Lifecycle.FirstBreachAt.Equal(originalBreach.Add(15*time.Second)) {
		t.Fatalf("missing pending decision = %+v", decision)
	}
}

func TestStaleObservationCannotCreateOrResolveAlert(t *testing.T) {
	observation := numericObservation(99)
	observation.ExpiresAt = evaluationTime
	rule := numericRule(domain.AlertOperatorGreaterThan, 90)

	ok := evaluateForTest(t, rule, alertInstance(domain.AlertStateOK), observation, evaluationTime)
	if ok.NextState != domain.AlertStateOK || ok.Reason != DecisionObservationStale || ok.Transition != nil {
		t.Fatalf("stale OK decision = %+v", ok)
	}

	pendingInstance := alertInstance(domain.AlertStatePending)
	pendingInstance.LastEvaluatedAt = timePointer(evaluationTime.Add(-20 * time.Second))
	originalBreach := *pendingInstance.FirstBreachAt
	pending := evaluateForTest(t, rule, pendingInstance, observation, evaluationTime)
	if pending.NextState != domain.AlertStatePending || pending.Lifecycle.FirstBreachAt == nil ||
		!pending.Lifecycle.FirstBreachAt.Equal(originalBreach.Add(20*time.Second)) {
		t.Fatalf("stale pending decision = %+v", pending)
	}

	firingObservation := numericObservation(0)
	firingObservation.ExpiresAt = evaluationTime
	firingInstance := alertInstance(domain.AlertStateFiring)
	firingInstance.RecoveryStartedAt = timePointer(evaluationTime.Add(-time.Minute))
	firing := evaluateForTest(t, rule, firingInstance, firingObservation, evaluationTime)
	if firing.NextState != domain.AlertStateFiring || firing.Lifecycle.RecoveryStartedAt != nil || firing.Transition != nil {
		t.Fatalf("stale firing decision = %+v", firing)
	}
}

func TestFiringDurationDecisions(t *testing.T) {
	rule := numericRule(domain.AlertOperatorGreaterThan, 80)
	rule.DurationSeconds = 60
	observation := numericObservation(90)

	started := evaluateForTest(t, rule, alertInstance(domain.AlertStateOK), observation, evaluationTime)
	if started.NextState != domain.AlertStatePending || started.Transition == nil ||
		started.Transition.Type != domain.AlertEventPendingStarted {
		t.Fatalf("started decision = %+v", started)
	}

	pending := alertInstance(domain.AlertStatePending)
	pending.FirstBreachAt = timePointer(evaluationTime.Add(-59 * time.Second))
	continuing := evaluateForTest(t, rule, pending, observation, evaluationTime)
	if continuing.NextState != domain.AlertStatePending || continuing.Reason != DecisionBreachContinues || continuing.Transition != nil {
		t.Fatalf("continuing decision = %+v", continuing)
	}

	pending.FirstBreachAt = timePointer(evaluationTime.Add(-60 * time.Second))
	firing := evaluateForTest(t, rule, pending, observation, evaluationTime)
	if firing.NextState != domain.AlertStateFiring || firing.Transition == nil ||
		firing.Transition.Type != domain.AlertEventFiringStarted || firing.Lifecycle.FiringAt == nil {
		t.Fatalf("firing decision = %+v", firing)
	}
}

func TestPendingRecoveryClearsBeforeFiring(t *testing.T) {
	rule := numericRule(domain.AlertOperatorGreaterThan, 80)
	rule.DurationSeconds = 60
	decision := evaluateForTest(t, rule, alertInstance(domain.AlertStatePending), numericObservation(80), evaluationTime)
	if decision.NextState != domain.AlertStateOK || decision.Reason != DecisionPendingCleared ||
		decision.Lifecycle.FirstBreachAt != nil || decision.Transition == nil ||
		decision.Transition.Type != domain.AlertEventPendingCleared {
		t.Fatalf("pending recovery decision = %+v", decision)
	}
}

func TestRecoveryThresholdDirectionAndNeutralBand(t *testing.T) {
	tests := []struct {
		name              string
		operator          domain.AlertOperator
		threshold         float64
		recoveryThreshold float64
		neutralValue      float64
		recoveryValue     float64
	}{
		{"high", domain.AlertOperatorGreaterThanOrEqual, 90, 80, 85, 80},
		{"low", domain.AlertOperatorLessThanOrEqual, 10, 20, 15, 20},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule := numericRule(test.operator, test.threshold)
			rule.RecoveryThreshold = floatPointer(test.recoveryThreshold)
			rule.RecoveryDurationSeconds = 30
			instance := alertInstance(domain.AlertStateFiring)

			neutral := evaluateForTest(t, rule, instance, numericObservation(test.neutralValue), evaluationTime)
			if neutral.NextState != domain.AlertStateFiring || neutral.Reason != DecisionFiringContinues ||
				neutral.Lifecycle.RecoveryStartedAt != nil {
				t.Fatalf("neutral decision = %+v", neutral)
			}

			recovery := evaluateForTest(t, rule, instance, numericObservation(test.recoveryValue), evaluationTime)
			if recovery.NextState != domain.AlertStateFiring || recovery.Reason != DecisionRecoveryStarted ||
				recovery.Lifecycle.RecoveryStartedAt == nil {
				t.Fatalf("recovery-start decision = %+v", recovery)
			}
		})
	}
}

func TestRecoveryDuration(t *testing.T) {
	rule := numericRule(domain.AlertOperatorGreaterThan, 80)
	rule.RecoveryDurationSeconds = 60
	instance := alertInstance(domain.AlertStateFiring)
	instance.RecoveryStartedAt = timePointer(evaluationTime.Add(-59 * time.Second))

	pending := evaluateForTest(t, rule, instance, numericObservation(80), evaluationTime)
	if pending.NextState != domain.AlertStateFiring || pending.Reason != DecisionRecoveryPending || pending.Transition != nil {
		t.Fatalf("pending recovery decision = %+v", pending)
	}

	instance.RecoveryStartedAt = timePointer(evaluationTime.Add(-60 * time.Second))
	resolved := evaluateForTest(t, rule, instance, numericObservation(80), evaluationTime)
	if resolved.NextState != domain.AlertStateResolved || resolved.Reason != DecisionResolved ||
		resolved.Transition == nil || resolved.Transition.Type != domain.AlertEventResolved || resolved.Lifecycle.ResolvedAt == nil {
		t.Fatalf("resolved decision = %+v", resolved)
	}

	rule.RecoveryDurationSeconds = 0
	immediate := alertInstance(domain.AlertStateFiring)
	resolved = evaluateForTest(t, rule, immediate, numericObservation(80), evaluationTime)
	if resolved.NextState != domain.AlertStateResolved {
		t.Fatalf("immediate recovery decision = %+v", resolved)
	}
}

func TestRecoveryWithoutHysteresisUsesInverseFiringPredicate(t *testing.T) {
	for _, test := range []struct {
		name     string
		operator domain.AlertOperator
		value    float64
	}{
		{"greater", domain.AlertOperatorGreaterThan, 80},
		{"greater equal", domain.AlertOperatorGreaterThanOrEqual, 79},
		{"less", domain.AlertOperatorLessThan, 80},
		{"less equal", domain.AlertOperatorLessThanOrEqual, 81},
		{"equal", domain.AlertOperatorEqual, 81},
	} {
		t.Run(test.name, func(t *testing.T) {
			rule := numericRule(test.operator, 80)
			decision := evaluateForTest(t, rule, alertInstance(domain.AlertStateFiring), numericObservation(test.value), evaluationTime)
			if decision.NextState != domain.AlertStateResolved || decision.Transition == nil ||
				decision.Transition.Type != domain.AlertEventResolved {
				t.Fatalf("inverse predicate decision = %+v", decision)
			}
		})
	}
}

func TestConditionRecoveryHonorsRecoveryDuration(t *testing.T) {
	rule := conditionRule(domain.AlertMetricServerOffline)
	rule.RecoveryDurationSeconds = 30
	instance := alertInstance(domain.AlertStateFiring)

	started := evaluateForTest(t, rule, instance, conditionObservation(false), evaluationTime)
	if started.NextState != domain.AlertStateFiring || started.Reason != DecisionRecoveryStarted ||
		started.Lifecycle.RecoveryStartedAt == nil {
		t.Fatalf("condition recovery start = %+v", started)
	}

	instance.RecoveryStartedAt = timePointer(evaluationTime.Add(-30 * time.Second))
	resolved := evaluateForTest(t, rule, instance, conditionObservation(false), evaluationTime)
	if resolved.NextState != domain.AlertStateResolved || resolved.Transition == nil {
		t.Fatalf("condition recovery completion = %+v", resolved)
	}
}

func TestResolvedStartsARepeatIncidentThroughPending(t *testing.T) {
	rule := numericRule(domain.AlertOperatorGreaterThan, 80)
	decision := evaluateForTest(t, rule, alertInstance(domain.AlertStateResolved), numericObservation(90), evaluationTime)
	if decision.NextState != domain.AlertStatePending || decision.Transition == nil ||
		decision.Transition.Type != domain.AlertEventPendingStarted ||
		decision.Transition.FromState != domain.AlertStateResolved {
		t.Fatalf("repeat incident decision = %+v", decision)
	}
}

func TestDisabledRuleProducesNoTransition(t *testing.T) {
	rule := numericRule(domain.AlertOperatorGreaterThan, 80)
	rule.Enabled = false
	decision := evaluateForTest(t, rule, alertInstance(domain.AlertStateOK), numericObservation(90), evaluationTime)
	if decision.NextState != domain.AlertStateOK || decision.Reason != DecisionRuleDisabled || decision.Transition != nil {
		t.Fatalf("disabled decision = %+v", decision)
	}
}

func TestEvaluationIsDeterministicAndDoesNotMutateInputs(t *testing.T) {
	rule := numericRule(domain.AlertOperatorGreaterThan, 80)
	rule.DurationSeconds = 60
	instance := alertInstance(domain.AlertStateOK)
	observation := numericObservation(90)
	originalRule, originalInstance, originalObservation := rule, instance, observation

	first := evaluateForTest(t, rule, instance, observation, evaluationTime)
	second := evaluateForTest(t, rule, instance, observation, evaluationTime)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("same input produced different decisions:\nfirst=%+v\nsecond=%+v", first, second)
	}
	if !reflect.DeepEqual(rule, originalRule) || !reflect.DeepEqual(instance, originalInstance) ||
		!reflect.DeepEqual(observation, originalObservation) {
		t.Fatal("Evaluate mutated an input")
	}
}

func TestEvaluateRejectsInvalidInputs(t *testing.T) {
	validRule := numericRule(domain.AlertOperatorGreaterThan, 80)
	validInstance := alertInstance(domain.AlertStateOK)
	validObservation := numericObservation(90)
	tests := []struct {
		name        string
		mutateRule  func(*domain.AlertRule)
		mutateState func(*domain.AlertInstance)
		mutateObs   func(*Observation)
		now         time.Time
		match       string
	}{
		{"invalid rule", func(rule *domain.AlertRule) { rule.Threshold = nil }, nil, nil, evaluationTime, "threshold"},
		{"rule identity", func(rule *domain.AlertRule) { rule.ID = 0 }, nil, nil, evaluationTime, "rule id"},
		{"instance identity", nil, func(instance *domain.AlertInstance) { instance.ID = 0 }, nil, evaluationTime, "instance id"},
		{"instance ownership", nil, func(instance *domain.AlertInstance) { instance.ServerID++ }, nil, evaluationTime, "does not belong"},
		{"evaluation time", nil, nil, nil, time.Time{}, "evaluation time"},
		{"evaluation time regression", nil, func(instance *domain.AlertInstance) {
			instance.LastEvaluatedAt = timePointer(evaluationTime.Add(time.Second))
		}, nil, evaluationTime, "cannot precede"},
		{"observation status", nil, nil, func(observation *Observation) { observation.Status = "unknown" }, evaluationTime, "status"},
		{"observation identity", nil, nil, func(observation *Observation) { observation.Identity = "" }, evaluationTime, "identity"},
		{"observation expiry", nil, nil, func(observation *Observation) { observation.ExpiresAt = observation.ObservedAt }, evaluationTime, "expiry"},
		{"future observation", nil, nil, func(observation *Observation) {
			observation.ObservedAt = evaluationTime.Add(time.Second)
			observation.ExpiresAt = evaluationTime.Add(time.Minute)
		}, evaluationTime, "after evaluation"},
		{"missing numeric value", nil, nil, func(observation *Observation) { observation.Value = nil }, evaluationTime, "numeric observation"},
		{"condition on numeric metric", nil, nil, func(observation *Observation) { observation.Value = nil; observation.Condition = boolPointer(true) }, evaluationTime, "numeric observation"},
		{"non-finite value", nil, nil, func(observation *Observation) { observation.Value = floatPointer(math.NaN()) }, evaluationTime, "finite"},
		{"missing with value", nil, nil, func(observation *Observation) {
			observation.Status = ObservationMissing
			observation.ExpiresAt = time.Time{}
		}, evaluationTime, "cannot contain"},
		{"oversized identity", nil, nil, func(observation *Observation) { observation.Identity = strings.Repeat("x", 201) }, evaluationTime, "exceeds"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule, instance, observation := validRule, validInstance, validObservation
			if test.mutateRule != nil {
				test.mutateRule(&rule)
			}
			if test.mutateState != nil {
				test.mutateState(&instance)
			}
			if test.mutateObs != nil {
				test.mutateObs(&observation)
			}
			if _, err := Evaluate(rule, instance, observation, test.now); err == nil || !strings.Contains(err.Error(), test.match) {
				t.Fatalf("error = %v, want %q", err, test.match)
			}
		})
	}
}

func TestConditionObservationShapeIsValidated(t *testing.T) {
	rule := conditionRule(domain.AlertMetricServerOffline)
	observation := conditionObservation(true)
	observation.Condition = nil
	if _, err := Evaluate(rule, alertInstance(domain.AlertStateOK), observation, evaluationTime); err == nil ||
		!strings.Contains(err.Error(), "condition observation") {
		t.Fatalf("missing condition error = %v", err)
	}
}
