package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

var ErrAlertRuleNotFound = errors.New("alert rule not found")
var ErrAlertInstanceNotFound = errors.New("alert instance not found")

const alertRuleDefinitionColumns = `id, name, target_type, server_id, metric, operator,
	threshold, recovery_threshold, duration_seconds, recovery_duration_seconds, severity,
	enabled, created_at, updated_at, revision`

func (s *Store) CreateAlertRuleDefinition(ctx context.Context, rule domain.AlertRule) (domain.AlertRule, error) {
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.TargetType == "" {
		rule.TargetType = "server"
	}
	if err := domain.ValidateAlertRule(rule); err != nil {
		return domain.AlertRule{}, err
	}
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_rule_definitions(
			name, target_type, server_id, metric, operator, threshold, recovery_threshold,
			duration_seconds, recovery_duration_seconds, severity, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.Name, rule.TargetType, rule.ServerID, rule.Metric, rule.Operator, rule.Threshold,
		rule.RecoveryThreshold, rule.DurationSeconds, rule.RecoveryDurationSeconds,
		rule.Severity, rule.Enabled, now, now)
	if err != nil {
		return domain.AlertRule{}, fmt.Errorf("create alert rule definition: %w", err)
	}
	rule.ID, _ = result.LastInsertId()
	return s.GetAlertRuleDefinition(ctx, rule.ID)
}

func (s *Store) GetAlertRuleDefinition(ctx context.Context, id int64) (domain.AlertRule, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+alertRuleDefinitionColumns+` FROM alert_rule_definitions WHERE id=?`, id)
	rule, err := scanAlertRuleDefinition(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.AlertRule{}, ErrAlertRuleNotFound
	}
	return rule, err
}

func (s *Store) ListAlertRuleDefinitions(ctx context.Context, serverID int64, limit int) ([]domain.AlertRule, error) {
	limit = boundedAlertLimit(limit)
	query := `SELECT ` + alertRuleDefinitionColumns + ` FROM alert_rule_definitions`
	args := make([]any, 0, 2)
	if serverID > 0 {
		query += ` WHERE server_id=?`
		args = append(args, serverID)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list alert rule definitions: %w", err)
	}
	defer rows.Close()
	rules := make([]domain.AlertRule, 0)
	for rows.Next() {
		rule, err := scanAlertRuleDefinition(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func (s *Store) UpdateAlertRuleDefinition(ctx context.Context, rule domain.AlertRule) (domain.AlertRule, error) {
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.TargetType == "" {
		rule.TargetType = "server"
	}
	if rule.ID < 1 || rule.Revision < 1 {
		return domain.AlertRule{}, errors.New("alert rule id and revision must be positive")
	}
	if err := domain.ValidateAlertRule(rule); err != nil {
		return domain.AlertRule{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.AlertRule{}, fmt.Errorf("begin alert rule update: %w", err)
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `
		UPDATE alert_rule_definitions SET
			name=?, target_type=?, server_id=?, metric=?, operator=?, threshold=?,
			recovery_threshold=?, duration_seconds=?, recovery_duration_seconds=?, severity=?,
			enabled=?, updated_at=?, revision=revision+1
		WHERE id=? AND revision=?`,
		rule.Name, rule.TargetType, rule.ServerID, rule.Metric, rule.Operator, rule.Threshold,
		rule.RecoveryThreshold, rule.DurationSeconds, rule.RecoveryDurationSeconds,
		rule.Severity, rule.Enabled, formatTime(time.Now().UTC()), rule.ID, rule.Revision)
	if err != nil {
		return domain.AlertRule{}, fmt.Errorf("update alert rule definition: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM alert_rule_definitions WHERE id=?`, rule.ID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return domain.AlertRule{}, ErrAlertRuleNotFound
		} else if err != nil {
			return domain.AlertRule{}, err
		}
		return domain.AlertRule{}, ErrConflict
	}
	updated, err := scanAlertRuleDefinition(tx.QueryRowContext(ctx,
		`SELECT `+alertRuleDefinitionColumns+` FROM alert_rule_definitions WHERE id=?`, rule.ID))
	if err != nil {
		return domain.AlertRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.AlertRule{}, fmt.Errorf("commit alert rule update: %w", err)
	}
	return updated, nil
}

func (s *Store) EnableAlertRuleDefinition(ctx context.Context, id, revision int64) (domain.AlertRule, error) {
	return s.setAlertRuleDefinitionEnabled(ctx, id, revision, true)
}

func (s *Store) DisableAlertRuleDefinition(ctx context.Context, id, revision int64) (domain.AlertRule, error) {
	return s.setAlertRuleDefinitionEnabled(ctx, id, revision, false)
}

func (s *Store) setAlertRuleDefinitionEnabled(ctx context.Context, id, revision int64, enabled bool) (domain.AlertRule, error) {
	if id < 1 || revision < 1 {
		return domain.AlertRule{}, errors.New("alert rule id and revision must be positive")
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE alert_rule_definitions SET enabled=?, updated_at=?, revision=revision+1
		WHERE id=? AND revision=?`, enabled, formatTime(time.Now().UTC()), id, revision)
	if err != nil {
		return domain.AlertRule{}, fmt.Errorf("set alert rule enabled state: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		if _, getErr := s.GetAlertRuleDefinition(ctx, id); errors.Is(getErr, ErrAlertRuleNotFound) {
			return domain.AlertRule{}, ErrAlertRuleNotFound
		}
		return domain.AlertRule{}, ErrConflict
	}
	return s.GetAlertRuleDefinition(ctx, id)
}

func scanAlertRuleDefinition(row scanner) (domain.AlertRule, error) {
	var rule domain.AlertRule
	var created, updated string
	var operator sql.NullString
	var threshold, recovery sql.NullFloat64
	if err := row.Scan(&rule.ID, &rule.Name, &rule.TargetType, &rule.ServerID, &rule.Metric,
		&operator, &threshold, &recovery, &rule.DurationSeconds,
		&rule.RecoveryDurationSeconds, &rule.Severity, &rule.Enabled, &created, &updated,
		&rule.Revision); err != nil {
		return domain.AlertRule{}, err
	}
	if operator.Valid {
		value := domain.AlertOperator(operator.String)
		rule.Operator = &value
	}
	if threshold.Valid {
		rule.Threshold = &threshold.Float64
	}
	if recovery.Valid {
		rule.RecoveryThreshold = &recovery.Float64
	}
	rule.CreatedAt = parseTime(created)
	rule.UpdatedAt = parseTime(updated)
	return rule, nil
}

const alertInstanceColumns = `id, rule_id, server_id, state, first_breach_at, firing_at,
	recovery_started_at, resolved_at, last_evaluated_sample_id, last_evaluated_at,
	last_observed_value, created_at, updated_at, revision, last_observation_source,
	last_observation_source_id, last_observation_source_at`

func (s *Store) CreateAlertInstance(ctx context.Context, instance domain.AlertInstance) (domain.AlertInstance, error) {
	if instance.State == "" {
		instance.State = domain.AlertStateOK
	}
	if err := domain.ValidateAlertInstance(instance); err != nil {
		return domain.AlertInstance{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.AlertInstance{}, fmt.Errorf("begin alert instance creation: %w", err)
	}
	defer tx.Rollback()
	var ruleServerID int64
	var ruleMetric domain.AlertMetric
	if err := tx.QueryRowContext(ctx, `SELECT server_id, metric FROM alert_rule_definitions WHERE id=?`, instance.RuleID).Scan(&ruleServerID, &ruleMetric); errors.Is(err, sql.ErrNoRows) {
		return domain.AlertInstance{}, ErrAlertRuleNotFound
	} else if err != nil {
		return domain.AlertInstance{}, fmt.Errorf("validate alert instance rule: %w", err)
	} else if ruleServerID != instance.ServerID {
		return domain.AlertInstance{}, errors.New("alert instance server does not match its rule server")
	}
	if instance.LastEvaluatedSampleID != nil {
		var sampleServerID int64
		if err := tx.QueryRowContext(ctx, `SELECT server_id FROM metrics_samples WHERE id=?`,
			*instance.LastEvaluatedSampleID).Scan(&sampleServerID); errors.Is(err, sql.ErrNoRows) {
			return domain.AlertInstance{}, errors.New("alert instance sample does not exist")
		} else if err != nil {
			return domain.AlertInstance{}, fmt.Errorf("validate alert instance sample: %w", err)
		} else if sampleServerID != instance.ServerID {
			return domain.AlertInstance{}, errors.New("alert instance sample belongs to another server")
		}
	}
	if instance.LastObservation != nil {
		expectedSource, ok := domain.ExpectedAlertObservationSource(ruleMetric)
		if !ok || instance.LastObservation.Source != expectedSource {
			return domain.AlertInstance{}, errors.New("alert instance observation source does not match its rule metric")
		}
		if err := validateAlertObservationWatermark(ctx, tx, instance.ServerID, *instance.LastObservation); err != nil {
			return domain.AlertInstance{}, err
		}
	}
	now := formatTime(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `
		INSERT INTO alert_instances(
			rule_id, server_id, state, first_breach_at, firing_at, recovery_started_at,
			resolved_at, last_evaluated_sample_id, last_evaluated_at, last_observed_value,
			created_at, updated_at, last_observation_source, last_observation_source_id,
			last_observation_source_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		instance.RuleID, instance.ServerID, instance.State, nullableTime(instance.FirstBreachAt),
		nullableTime(instance.FiringAt), nullableTime(instance.RecoveryStartedAt),
		nullableTime(instance.ResolvedAt), instance.LastEvaluatedSampleID,
		nullableTime(instance.LastEvaluatedAt), instance.LastObservedValue, now, now,
		observationSourceValue(instance.LastObservation), observationSourceID(instance.LastObservation),
		observationSourceTime(instance.LastObservation))
	if err != nil {
		return domain.AlertInstance{}, fmt.Errorf("create alert instance: %w", err)
	}
	instance.ID, _ = result.LastInsertId()
	created, err := scanAlertInstance(tx.QueryRowContext(ctx,
		`SELECT `+alertInstanceColumns+` FROM alert_instances WHERE id=?`, instance.ID))
	if err != nil {
		return domain.AlertInstance{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.AlertInstance{}, fmt.Errorf("commit alert instance creation: %w", err)
	}
	return created, nil
}

func (s *Store) GetAlertInstance(ctx context.Context, id int64) (domain.AlertInstance, error) {
	instance, err := scanAlertInstance(s.db.QueryRowContext(ctx,
		`SELECT `+alertInstanceColumns+` FROM alert_instances WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.AlertInstance{}, ErrAlertInstanceNotFound
	}
	return instance, err
}

func (s *Store) GetAlertInstanceForRule(ctx context.Context, ruleID, serverID int64) (domain.AlertInstance, error) {
	instance, err := scanAlertInstance(s.db.QueryRowContext(ctx,
		`SELECT `+alertInstanceColumns+` FROM alert_instances WHERE rule_id=? AND server_id=?`, ruleID, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.AlertInstance{}, ErrAlertInstanceNotFound
	}
	return instance, err
}

func (s *Store) UpdateAlertInstanceState(ctx context.Context, instance domain.AlertInstance) (domain.AlertInstance, error) {
	if instance.ID < 1 || instance.Revision < 1 {
		return domain.AlertInstance{}, errors.New("alert instance id and revision must be positive")
	}
	if err := domain.ValidateAlertInstance(instance); err != nil {
		return domain.AlertInstance{}, err
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE alert_instances SET state=?, first_breach_at=?, firing_at=?, recovery_started_at=?,
			resolved_at=?, last_observed_value=?, updated_at=?, revision=revision+1
		WHERE id=? AND revision=?`,
		instance.State, nullableTime(instance.FirstBreachAt), nullableTime(instance.FiringAt),
		nullableTime(instance.RecoveryStartedAt), nullableTime(instance.ResolvedAt),
		instance.LastObservedValue, formatTime(time.Now().UTC()), instance.ID, instance.Revision)
	if err != nil {
		return domain.AlertInstance{}, fmt.Errorf("update alert instance state: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		if _, getErr := s.GetAlertInstance(ctx, instance.ID); errors.Is(getErr, ErrAlertInstanceNotFound) {
			return domain.AlertInstance{}, ErrAlertInstanceNotFound
		}
		return domain.AlertInstance{}, ErrConflict
	}
	return s.GetAlertInstance(ctx, instance.ID)
}

func (s *Store) UpdateAlertInstanceEvaluationCursor(ctx context.Context, id, revision int64, sampleID *int64, evaluatedAt *time.Time, observedValue *float64) (domain.AlertInstance, error) {
	if id < 1 || revision < 1 {
		return domain.AlertInstance{}, errors.New("alert instance id and revision must be positive")
	}
	if sampleID != nil && *sampleID < 1 {
		return domain.AlertInstance{}, errors.New("alert instance sample id must be positive")
	}
	current, err := s.GetAlertInstance(ctx, id)
	if err != nil {
		return domain.AlertInstance{}, err
	}
	if current.Revision != revision {
		return domain.AlertInstance{}, ErrConflict
	}
	current.LastEvaluatedSampleID = sampleID
	current.LastEvaluatedAt = evaluatedAt
	current.LastObservedValue = observedValue
	if err := domain.ValidateAlertInstance(current); err != nil {
		return domain.AlertInstance{}, err
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE alert_instances SET last_evaluated_sample_id=?, last_evaluated_at=?,
			last_observed_value=?, updated_at=?, revision=revision+1
		WHERE id=? AND revision=? AND (
			? IS NULL OR EXISTS (
				SELECT 1 FROM metrics_samples ms
				WHERE ms.id=? AND ms.server_id=alert_instances.server_id
			)
		)`, sampleID, nullableTime(evaluatedAt), observedValue, formatTime(time.Now().UTC()),
		id, revision, sampleID, sampleID)
	if err != nil {
		return domain.AlertInstance{}, fmt.Errorf("update alert instance evaluation cursor: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		if _, getErr := s.GetAlertInstance(ctx, id); errors.Is(getErr, ErrAlertInstanceNotFound) {
			return domain.AlertInstance{}, ErrAlertInstanceNotFound
		}
		return domain.AlertInstance{}, ErrConflict
	}
	return s.GetAlertInstance(ctx, id)
}

func scanAlertInstance(row scanner) (domain.AlertInstance, error) {
	var instance domain.AlertInstance
	var firstBreach, firing, recovery, resolved, evaluated sql.NullString
	var sampleID sql.NullInt64
	var observed sql.NullFloat64
	var created, updated string
	var observationSource, observationAt sql.NullString
	var observationID sql.NullInt64
	if err := row.Scan(&instance.ID, &instance.RuleID, &instance.ServerID, &instance.State,
		&firstBreach, &firing, &recovery, &resolved, &sampleID, &evaluated, &observed,
		&created, &updated, &instance.Revision, &observationSource, &observationID, &observationAt); err != nil {
		return domain.AlertInstance{}, err
	}
	instance.FirstBreachAt = parsedTimePointer(firstBreach)
	instance.FiringAt = parsedTimePointer(firing)
	instance.RecoveryStartedAt = parsedTimePointer(recovery)
	instance.ResolvedAt = parsedTimePointer(resolved)
	instance.LastEvaluatedAt = parsedTimePointer(evaluated)
	if sampleID.Valid {
		instance.LastEvaluatedSampleID = &sampleID.Int64
	}
	if observed.Valid {
		instance.LastObservedValue = &observed.Float64
	}
	if observationSource.Valid || observationID.Valid || observationAt.Valid {
		if !observationSource.Valid || !observationID.Valid || !observationAt.Valid {
			return domain.AlertInstance{}, errors.New("alert instance has a partial observation watermark")
		}
		instance.LastObservation = &domain.AlertObservationWatermark{
			Source:   domain.AlertObservationSource(observationSource.String),
			SourceID: observationID.Int64, SourceAt: parseTime(observationAt.String),
		}
	}
	instance.CreatedAt = parseTime(created)
	instance.UpdatedAt = parseTime(updated)
	return instance, nil
}

type observationQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func validateAlertObservationWatermark(ctx context.Context, query observationQueryer, serverID int64, watermark domain.AlertObservationWatermark) error {
	var sourceServerID int64
	var sourceTimestamp string
	switch watermark.Source {
	case domain.AlertObservationMetricsSample:
		err := query.QueryRowContext(ctx, `SELECT server_id, timestamp FROM metrics_samples WHERE id=?`, watermark.SourceID).
			Scan(&sourceServerID, &sourceTimestamp)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("alert observation metrics sample does not exist")
		}
		if err != nil {
			return fmt.Errorf("validate alert observation metrics sample: %w", err)
		}
	case domain.AlertObservationMonitoringHistory:
		var state string
		err := query.QueryRowContext(ctx, `SELECT server_id, checked_at, state FROM monitoring_history WHERE id=?`, watermark.SourceID).
			Scan(&sourceServerID, &sourceTimestamp, &state)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("alert observation monitoring point does not exist")
		}
		if err != nil {
			return fmt.Errorf("validate alert observation monitoring point: %w", err)
		}
		if state != "online" && state != "offline" {
			return errors.New("alert observation monitoring state is unsupported")
		}
	default:
		return fmt.Errorf("alert observation source %q is unsupported", watermark.Source)
	}
	if sourceServerID != serverID {
		return errors.New("alert observation source belongs to another server")
	}
	if !parseTime(sourceTimestamp).Equal(watermark.SourceAt) {
		return errors.New("alert observation source timestamp does not match persisted source")
	}
	return nil
}

func observationSourceValue(watermark *domain.AlertObservationWatermark) any {
	if watermark == nil {
		return nil
	}
	return watermark.Source
}
func observationSourceID(watermark *domain.AlertObservationWatermark) any {
	if watermark == nil {
		return nil
	}
	return watermark.SourceID
}
func observationSourceTime(watermark *domain.AlertObservationWatermark) any {
	if watermark == nil {
		return nil
	}
	return formatTime(watermark.SourceAt)
}

const alertEventColumns = `id, event_key, instance_id, rule_id, server_id, event_type,
	from_state, to_state, sample_id, observed_value, rule_revision, metric, operator,
	threshold, recovery_threshold, duration_seconds, recovery_duration_seconds, severity,
	summary, correlation_id, actor_type, actor_id, occurred_at, created_at`

// AppendAlertEvent is the store's only transition-event mutation. The store
// intentionally exposes no operation for editing or clearing event relationships.
func (s *Store) AppendAlertEvent(ctx context.Context, event domain.AlertEvent) (domain.AlertEvent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.AlertEvent{}, fmt.Errorf("begin alert event append: %w", err)
	}
	defer tx.Rollback()
	created, err := appendAlertEventTx(ctx, tx, event)
	if err != nil {
		return domain.AlertEvent{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.AlertEvent{}, fmt.Errorf("commit alert event append: %w", err)
	}
	return created, nil
}

type alertEventTransaction interface {
	observationQueryer
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func appendAlertEventTx(ctx context.Context, tx alertEventTransaction, event domain.AlertEvent) (domain.AlertEvent, error) {
	if err := domain.ValidateAlertEvent(event); err != nil {
		return domain.AlertEvent{}, err
	}
	if event.ActorType == "" {
		event.ActorType = "system"
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	rule, err := scanAlertRuleDefinition(tx.QueryRowContext(ctx,
		`SELECT `+alertRuleDefinitionColumns+` FROM alert_rule_definitions WHERE id=?`, *event.RuleID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.AlertEvent{}, ErrAlertRuleNotFound
	}
	if err != nil {
		return domain.AlertEvent{}, fmt.Errorf("load alert event rule snapshot: %w", err)
	}
	if rule.ServerID != *event.ServerID || !alertEventSnapshotMatchesRule(event, rule) {
		return domain.AlertEvent{}, errors.New("alert event snapshot does not match the referenced rule revision")
	}
	var instanceRuleID, instanceServerID int64
	if err := tx.QueryRowContext(ctx, `SELECT rule_id, server_id FROM alert_instances WHERE id=?`,
		*event.InstanceID).Scan(&instanceRuleID, &instanceServerID); errors.Is(err, sql.ErrNoRows) {
		return domain.AlertEvent{}, ErrAlertInstanceNotFound
	} else if err != nil {
		return domain.AlertEvent{}, fmt.Errorf("validate alert event instance: %w", err)
	} else if instanceRuleID != *event.RuleID || instanceServerID != *event.ServerID {
		return domain.AlertEvent{}, errors.New("alert event instance, rule, and server do not match")
	}
	if event.SampleID != nil {
		var sampleServerID int64
		if err := tx.QueryRowContext(ctx, `SELECT server_id FROM metrics_samples WHERE id=?`,
			*event.SampleID).Scan(&sampleServerID); errors.Is(err, sql.ErrNoRows) {
			return domain.AlertEvent{}, errors.New("alert event sample does not exist")
		} else if err != nil {
			return domain.AlertEvent{}, fmt.Errorf("validate alert event sample: %w", err)
		} else if sampleServerID != *event.ServerID {
			return domain.AlertEvent{}, errors.New("alert event sample belongs to another server")
		}
	}
	now := formatTime(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `
		INSERT INTO alert_transition_events(
			event_key, instance_id, rule_id, server_id, event_type, from_state, to_state,
			sample_id, observed_value, rule_revision, metric, operator, threshold,
			recovery_threshold, duration_seconds, recovery_duration_seconds, severity,
			summary, correlation_id, actor_type, actor_id, occurred_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.EventKey, event.InstanceID, event.RuleID, event.ServerID, event.Type,
		event.FromState, event.ToState, event.SampleID, event.ObservedValue, event.RuleRevision,
		event.Metric, event.Operator, event.Threshold, event.RecoveryThreshold,
		event.DurationSeconds, event.RecoveryDurationSeconds, event.Severity, event.Summary,
		event.CorrelationID, event.ActorType, event.ActorID, formatTime(event.OccurredAt), now)
	if err != nil {
		return domain.AlertEvent{}, fmt.Errorf("append alert event: %w", err)
	}
	event.ID, _ = result.LastInsertId()
	created, err := scanAlertTransitionEvent(tx.QueryRowContext(ctx,
		`SELECT `+alertEventColumns+` FROM alert_transition_events WHERE id=?`, event.ID))
	if err != nil {
		return domain.AlertEvent{}, err
	}
	return created, nil
}

func (s *Store) ListAlertEventsByServer(ctx context.Context, serverID int64, limit int) ([]domain.AlertEvent, error) {
	if serverID < 1 {
		return nil, errors.New("alert event server_id must be positive")
	}
	return s.listAlertTransitionEvents(ctx, `server_id=?`, serverID, limit)
}

func (s *Store) ListAlertEventsByRule(ctx context.Context, ruleID int64, limit int) ([]domain.AlertEvent, error) {
	if ruleID < 1 {
		return nil, errors.New("alert event rule_id must be positive")
	}
	return s.listAlertTransitionEvents(ctx, `rule_id=?`, ruleID, limit)
}

func (s *Store) getAlertTransitionEvent(ctx context.Context, id int64) (domain.AlertEvent, error) {
	return scanAlertTransitionEvent(s.db.QueryRowContext(ctx,
		`SELECT `+alertEventColumns+` FROM alert_transition_events WHERE id=?`, id))
}

func (s *Store) listAlertTransitionEvents(ctx context.Context, predicate string, value int64, limit int) ([]domain.AlertEvent, error) {
	limit = boundedAlertLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT `+alertEventColumns+`
		FROM alert_transition_events WHERE `+predicate+` ORDER BY occurred_at DESC, id DESC LIMIT ?`, value, limit)
	if err != nil {
		return nil, fmt.Errorf("list alert transition events: %w", err)
	}
	defer rows.Close()
	events := make([]domain.AlertEvent, 0)
	for rows.Next() {
		event, err := scanAlertTransitionEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func scanAlertTransitionEvent(row scanner) (domain.AlertEvent, error) {
	var event domain.AlertEvent
	var instanceID, ruleID, serverID, sampleID, actorID sql.NullInt64
	var fromState, operator sql.NullString
	var observed, threshold, recoveryThreshold sql.NullFloat64
	var occurred, created string
	if err := row.Scan(&event.ID, &event.EventKey, &instanceID, &ruleID, &serverID,
		&event.Type, &fromState, &event.ToState, &sampleID, &observed, &event.RuleRevision,
		&event.Metric, &operator, &threshold, &recoveryThreshold, &event.DurationSeconds,
		&event.RecoveryDurationSeconds, &event.Severity, &event.Summary,
		&event.CorrelationID, &event.ActorType, &actorID, &occurred, &created); err != nil {
		return domain.AlertEvent{}, err
	}
	event.InstanceID = nullInt64Pointer(instanceID)
	event.RuleID = nullInt64Pointer(ruleID)
	event.ServerID = nullInt64Pointer(serverID)
	event.SampleID = nullInt64Pointer(sampleID)
	event.ActorID = nullInt64Pointer(actorID)
	if fromState.Valid {
		state := domain.AlertState(fromState.String)
		event.FromState = &state
	}
	if observed.Valid {
		event.ObservedValue = &observed.Float64
	}
	if operator.Valid {
		value := domain.AlertOperator(operator.String)
		event.Operator = &value
	}
	if threshold.Valid {
		event.Threshold = &threshold.Float64
	}
	if recoveryThreshold.Valid {
		event.RecoveryThreshold = &recoveryThreshold.Float64
	}
	event.OccurredAt = parseTime(occurred)
	event.CreatedAt = parseTime(created)
	return event, nil
}

func alertEventSnapshotMatchesRule(event domain.AlertEvent, rule domain.AlertRule) bool {
	return event.RuleRevision == rule.Revision && event.Metric == rule.Metric &&
		equalAlertOperatorPointers(event.Operator, rule.Operator) &&
		equalFloatPointers(event.Threshold, rule.Threshold) &&
		equalFloatPointers(event.RecoveryThreshold, rule.RecoveryThreshold) &&
		event.DurationSeconds == rule.DurationSeconds &&
		event.RecoveryDurationSeconds == rule.RecoveryDurationSeconds &&
		event.Severity == rule.Severity
}

func equalAlertOperatorPointers(left, right *domain.AlertOperator) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

func equalFloatPointers(left, right *float64) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

func nullableTime(value *time.Time) any {
	if value == nil || value.IsZero() {
		return nil
	}
	return formatTime(*value)
}

func parsedTimePointer(value sql.NullString) *time.Time {
	if !value.Valid {
		return nil
	}
	parsed := parseTime(value.String)
	return &parsed
}

func nullInt64Pointer(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	return &value.Int64
}

func boundedAlertLimit(limit int) int {
	if limit < 1 || limit > 200 {
		return 50
	}
	return limit
}
