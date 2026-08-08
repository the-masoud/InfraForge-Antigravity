package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	alertcore "github.com/infraforge/infraforge/internal/alerts"
	"github.com/infraforge/infraforge/internal/domain"
)

var _ alertcore.TransitionRepository = (*Store)(nil)

var ErrObservationOutOfOrder = errors.New("alert observation is older than the accepted watermark")
var ErrAbsenceNoLongerValid = errors.New("derived absence is no longer valid")

type alertTransitionTransaction interface {
	alertEventTransaction
	Commit() error
	Rollback() error
}

type immediateAlertTransition struct {
	conn *sql.Conn
	done bool
}

func (t *immediateAlertTransition) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return t.conn.QueryRowContext(ctx, query, args...)
}

func (t *immediateAlertTransition) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return t.conn.ExecContext(ctx, query, args...)
}

func (t *immediateAlertTransition) Commit() error {
	if t.done {
		return sql.ErrTxDone
	}
	_, err := t.conn.ExecContext(context.Background(), `COMMIT`)
	if err != nil {
		_, _ = t.conn.ExecContext(context.Background(), `ROLLBACK`)
	}
	t.done = true
	closeErr := t.conn.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (t *immediateAlertTransition) Rollback() error {
	if t.done {
		return sql.ErrTxDone
	}
	_, err := t.conn.ExecContext(context.Background(), `ROLLBACK`)
	t.done = true
	closeErr := t.conn.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func beginAlertTransition(ctx context.Context, db *sql.DB, immediate bool) (alertTransitionTransaction, error) {
	if !immediate {
		return db.BeginTx(ctx, nil)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		conn.Close()
		return nil, err
	}
	return &immediateAlertTransition{conn: conn}, nil
}

func (s *Store) ApplyAlertTransition(
	ctx context.Context,
	request alertcore.TransitionRequest,
) (alertcore.TransitionResult, error) {
	if err := alertcore.ValidateTransitionRequest(request); err != nil {
		return alertcore.TransitionResult{}, err
	}
	tx, err := beginAlertTransition(ctx, s.db, request.DerivedAbsence != nil)
	if err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("begin alert transition: %w", err)
	}
	defer tx.Rollback()

	rule, err := scanAlertRuleDefinition(tx.QueryRowContext(ctx,
		`SELECT `+alertRuleDefinitionColumns+` FROM alert_rule_definitions WHERE id=?`, request.RuleID))
	if errors.Is(err, sql.ErrNoRows) {
		return alertcore.TransitionResult{}, ErrAlertRuleNotFound
	}
	if err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("load alert transition rule: %w", err)
	}
	if rule.Revision != request.Decision.ExpectedRuleRevision {
		return alertcore.TransitionResult{}, ErrConflict
	}

	instance, err := scanAlertInstance(tx.QueryRowContext(ctx,
		`SELECT `+alertInstanceColumns+` FROM alert_instances WHERE id=?`, request.InstanceID))
	if errors.Is(err, sql.ErrNoRows) {
		return alertcore.TransitionResult{}, ErrAlertInstanceNotFound
	}
	if err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("load alert transition instance: %w", err)
	}
	if instance.RuleID != rule.ID || instance.ServerID != rule.ServerID {
		return alertcore.TransitionResult{}, errors.New("alert transition instance does not match its rule and server")
	}
	if instance.Revision != request.Decision.ExpectedInstanceRevision {
		return alertcore.TransitionResult{}, ErrConflict
	}
	if request.DerivedAbsence != nil {
		evidence := request.DerivedAbsence
		if rule.Metric != domain.AlertMetricNoMonitoringData {
			return alertcore.TransitionResult{}, errors.New("derived absence is supported only for no_monitoring_data")
		}
		if evidence.ServerID != instance.ServerID {
			return alertcore.TransitionResult{}, errors.New("derived absence belongs to another server")
		}
		var freshExists int
		cutoffUTC := evidence.Cutoff.UTC()
		cutoffSecond := cutoffUTC.Format("2006-01-02T15:04:05")
		// formatTime uses RFC3339Nano, whose optional fractional component is not
		// lexically sortable within one second. Compare the fixed UTC second prefix
		// first, then a right-padded numeric nanosecond fraction. A sample exactly at
		// the cutoff is fresh, so verified absence requires no timestamp >= cutoff.
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM metrics_samples WHERE server_id=? AND (
				substr(timestamp,1,19)>? OR (
					substr(timestamp,1,19)=? AND
					CAST(substr(
						CASE WHEN instr(timestamp,'.')=0 THEN '0'
						ELSE substr(timestamp,instr(timestamp,'.')+1) END || '000000000',1,9
					) AS INTEGER)>=?
				)
			)
		)`, instance.ServerID, cutoffSecond, cutoffSecond, cutoffUTC.Nanosecond()).Scan(&freshExists); err != nil {
			return alertcore.TransitionResult{}, fmt.Errorf("verify derived absence: %w", err)
		}
		if freshExists != 0 {
			return alertcore.TransitionResult{}, ErrAbsenceNoLongerValid
		}
	}
	expectedSource, ok := domain.ExpectedAlertObservationSource(rule.Metric)
	if !ok {
		return alertcore.TransitionResult{}, errors.New("alert rule has no supported observation source")
	}
	if request.Observation != nil {
		reference := request.Observation
		if reference.Source != expectedSource {
			return alertcore.TransitionResult{}, errors.New("alert observation source does not match the rule metric")
		}
		if reference.Source == domain.AlertObservationMetricsSample {
			if request.SampleID == nil || *request.SampleID != reference.SourceID {
				return alertcore.TransitionResult{}, errors.New("alert metrics observation does not match its sample cursor")
			}
		} else if request.SampleID != nil {
			return alertcore.TransitionResult{}, errors.New("monitoring observation cannot use a metrics sample cursor")
		}
		candidate := domain.AlertObservationWatermark{
			Source: reference.Source, SourceID: reference.SourceID, SourceAt: reference.SourceTimestamp,
		}
		if err := validateAlertObservationWatermark(ctx, tx, instance.ServerID, candidate); err != nil {
			return alertcore.TransitionResult{}, err
		}
		if observationWatermarkOlder(instance.LastObservation, &candidate, expectedSource) {
			return alertcore.TransitionResult{}, ErrObservationOutOfOrder
		}
	}

	classification, desired, err := alertcore.ClassifyTransitionDecision(instance, request)
	if err != nil {
		return alertcore.TransitionResult{}, err
	}
	if classification == alertcore.DecisionTrueNoOp {
		if err := tx.Commit(); err != nil {
			return alertcore.TransitionResult{}, fmt.Errorf("commit alert transition no-op: %w", err)
		}
		return alertcore.TransitionResult{Status: alertcore.TransitionNoOp, Instance: instance}, nil
	}
	if !rule.Enabled {
		return alertcore.TransitionResult{}, ErrConflict
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE alert_instances SET state=?, first_breach_at=?, firing_at=?, recovery_started_at=?,
			resolved_at=?, last_evaluated_sample_id=?, last_evaluated_at=?, last_observed_value=?,
			last_observation_source=?, last_observation_source_id=?, last_observation_source_at=?,
			updated_at=?, revision=revision+1
		WHERE id=? AND revision=? AND state=?`,
		desired.State, nullableTime(desired.FirstBreachAt), nullableTime(desired.FiringAt),
		nullableTime(desired.RecoveryStartedAt), nullableTime(desired.ResolvedAt),
		desired.LastEvaluatedSampleID, nullableTime(desired.LastEvaluatedAt),
		desired.LastObservedValue, observationSourceValue(desired.LastObservation),
		observationSourceID(desired.LastObservation), observationSourceTime(desired.LastObservation),
		formatTime(time.Now().UTC()), desired.ID,
		request.Decision.ExpectedInstanceRevision, instance.State)
	if err != nil {
		if isSQLiteContention(err) {
			return alertcore.TransitionResult{}, ErrConflict
		}
		return alertcore.TransitionResult{}, fmt.Errorf("update alert transition instance: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return alertcore.TransitionResult{}, ErrConflict
	}
	updated, err := scanAlertInstance(tx.QueryRowContext(ctx,
		`SELECT `+alertInstanceColumns+` FROM alert_instances WHERE id=?`, instance.ID))
	if err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("load applied alert instance update: %w", err)
	}
	if classification == alertcore.DecisionCheckpoint {
		if err := tx.Commit(); err != nil {
			return alertcore.TransitionResult{}, fmt.Errorf("commit alert checkpoint: %w", err)
		}
		return alertcore.TransitionResult{
			Status: alertcore.TransitionCheckpointApplied, Instance: updated,
		}, nil
	}

	intent := request.Decision.Transition
	fromState := intent.FromState
	event := domain.AlertEvent{
		EventKey: transitionEventKey(request), InstanceID: &instance.ID,
		RuleID: &rule.ID, ServerID: &rule.ServerID, Type: intent.Type,
		FromState: &fromState, ToState: intent.ToState, SampleID: request.SampleID,
		ObservedValue: request.Decision.ObservedValue, RuleRevision: rule.Revision,
		Metric: rule.Metric, Operator: rule.Operator, Threshold: rule.Threshold,
		RecoveryThreshold: rule.RecoveryThreshold, DurationSeconds: rule.DurationSeconds,
		RecoveryDurationSeconds: rule.RecoveryDurationSeconds, Severity: rule.Severity,
		Summary: string(request.Decision.Reason), ActorType: "system",
		OccurredAt: request.Decision.EvaluatedAt,
	}
	createdEvent, err := appendAlertEventTx(ctx, tx, event)
	if err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("persist alert transition event: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("commit alert transition: %w", err)
	}
	return alertcore.TransitionResult{
		Status: alertcore.TransitionApplied, Instance: updated, Event: &createdEvent,
	}, nil
}

func observationWatermarkOlder(current, candidate *domain.AlertObservationWatermark, expected domain.AlertObservationSource) bool {
	if current == nil || candidate == nil || current.Source != expected || candidate.Source != expected {
		return false
	}
	if candidate.SourceAt.Before(current.SourceAt) {
		return true
	}
	return candidate.SourceAt.Equal(current.SourceAt) && candidate.SourceID < current.SourceID
}

func transitionEventKey(request alertcore.TransitionRequest) string {
	intent := request.Decision.Transition
	payload := fmt.Sprintf("%d\x00%d\x00%d\x00%d\x00%s\x00%s\x00%s",
		request.RuleID, request.InstanceID, request.Decision.ExpectedRuleRevision,
		request.Decision.ExpectedInstanceRevision, intent.Type,
		request.Decision.ObservationIdentity,
		request.Decision.ObservationTimestamp.UTC().Format(time.RFC3339Nano))
	digest := sha256.Sum256([]byte(payload))
	return fmt.Sprintf("%x", digest[:])
}

func isSQLiteContention(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "database is locked") ||
		strings.Contains(message, "database table is locked") ||
		strings.Contains(message, "sqlite_busy")
}
