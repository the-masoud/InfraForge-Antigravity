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

func (s *Store) ApplyAlertTransition(
	ctx context.Context,
	request alertcore.TransitionRequest,
) (alertcore.TransitionResult, error) {
	if err := alertcore.ValidateTransitionRequest(request); err != nil {
		return alertcore.TransitionResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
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

	intent := request.Decision.Transition
	if intent == nil {
		if instance.State != request.Decision.NextState {
			return alertcore.TransitionResult{}, ErrConflict
		}
		if err := tx.Commit(); err != nil {
			return alertcore.TransitionResult{}, fmt.Errorf("commit alert transition no-op: %w", err)
		}
		return alertcore.TransitionResult{Status: alertcore.TransitionNoOp, Instance: instance}, nil
	}
	if !rule.Enabled || instance.State != intent.FromState {
		return alertcore.TransitionResult{}, ErrConflict
	}
	if request.SampleID != nil {
		var sampleServerID int64
		if err := tx.QueryRowContext(ctx, `SELECT server_id FROM metrics_samples WHERE id=?`,
			*request.SampleID).Scan(&sampleServerID); errors.Is(err, sql.ErrNoRows) {
			return alertcore.TransitionResult{}, errors.New("alert transition sample does not exist")
		} else if err != nil {
			return alertcore.TransitionResult{}, fmt.Errorf("validate alert transition sample: %w", err)
		} else if sampleServerID != instance.ServerID {
			return alertcore.TransitionResult{}, errors.New("alert transition sample belongs to another server")
		}
	}

	desired := instance
	desired.State = request.Decision.NextState
	desired.FirstBreachAt = request.Decision.Lifecycle.FirstBreachAt
	desired.FiringAt = request.Decision.Lifecycle.FiringAt
	desired.RecoveryStartedAt = request.Decision.Lifecycle.RecoveryStartedAt
	desired.ResolvedAt = request.Decision.Lifecycle.ResolvedAt
	desired.LastEvaluatedSampleID = request.SampleID
	desired.LastEvaluatedAt = &request.Decision.EvaluatedAt
	desired.LastObservedValue = request.Decision.ObservedValue
	if err := domain.ValidateAlertInstance(desired); err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("validate alert transition instance: %w", err)
	}

	result, err := tx.ExecContext(ctx, `
		UPDATE alert_instances SET state=?, first_breach_at=?, firing_at=?, recovery_started_at=?,
			resolved_at=?, last_evaluated_sample_id=?, last_evaluated_at=?, last_observed_value=?,
			updated_at=?, revision=revision+1
		WHERE id=? AND revision=? AND state=?`,
		desired.State, nullableTime(desired.FirstBreachAt), nullableTime(desired.FiringAt),
		nullableTime(desired.RecoveryStartedAt), nullableTime(desired.ResolvedAt),
		desired.LastEvaluatedSampleID, nullableTime(desired.LastEvaluatedAt),
		desired.LastObservedValue, formatTime(time.Now().UTC()), desired.ID,
		request.Decision.ExpectedInstanceRevision, intent.FromState)
	if err != nil {
		if isSQLiteContention(err) {
			return alertcore.TransitionResult{}, ErrConflict
		}
		return alertcore.TransitionResult{}, fmt.Errorf("update alert transition instance: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return alertcore.TransitionResult{}, ErrConflict
	}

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
	updated, err := scanAlertInstance(tx.QueryRowContext(ctx,
		`SELECT `+alertInstanceColumns+` FROM alert_instances WHERE id=?`, instance.ID))
	if err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("load applied alert transition: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return alertcore.TransitionResult{}, fmt.Errorf("commit alert transition: %w", err)
	}
	return alertcore.TransitionResult{
		Status: alertcore.TransitionApplied, Instance: updated, Event: &createdEvent,
	}, nil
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
