package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func (s *Store) CreateMonitor(ctx context.Context, input domain.Monitor) (domain.Monitor, error) {
	if strings.TrimSpace(input.Name) == "" || input.TargetID < 1 {
		return domain.Monitor{}, errors.New("monitor name and target are required")
	}
	if input.TargetType == "" {
		input.TargetType = "server"
	}
	if input.ScheduleKind == "" {
		input.ScheduleKind = "interval"
	}
	if input.Timezone == "" {
		input.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(input.Timezone); err != nil {
		return domain.Monitor{}, errors.New("timezone must be a valid IANA timezone")
	}
	next, err := nextSchedule(input.ScheduleKind, input.ScheduleValue, input.Timezone, time.Now().UTC())
	if err != nil {
		return domain.Monitor{}, err
	}
	if input.TimeoutSeconds < 1 || input.TimeoutSeconds > 300 {
		input.TimeoutSeconds = 30
	}
	input.Enabled = true
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO monitors(
			name, target_type, target_id, schedule_kind, schedule_value, timezone,
			timeout_seconds, enabled, next_run_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		input.Name, input.TargetType, input.TargetID, input.ScheduleKind, input.ScheduleValue,
		input.Timezone, input.TimeoutSeconds, input.Enabled, formatTime(next), now, now)
	if err != nil {
		return domain.Monitor{}, err
	}
	id, _ := result.LastInsertId()
	return s.GetMonitor(ctx, id)
}

func (s *Store) GetMonitor(ctx context.Context, id int64) (domain.Monitor, error) {
	var item domain.Monitor
	var transition, next sql.NullString
	var created, updated string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, target_type, target_id, schedule_kind, schedule_value, timezone,
			timeout_seconds, enabled, consecutive_failures, last_state, last_transition_at,
			next_run_at, created_at, updated_at, revision
		FROM monitors WHERE id=?`, id).
		Scan(&item.ID, &item.Name, &item.TargetType, &item.TargetID, &item.ScheduleKind,
			&item.ScheduleValue, &item.Timezone, &item.TimeoutSeconds, &item.Enabled,
			&item.ConsecutiveFailures, &item.LastState, &transition, &next,
			&created, &updated, &item.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Monitor{}, ErrNotFound
	}
	if err != nil {
		return domain.Monitor{}, err
	}
	item.CreatedAt, item.UpdatedAt = parseTime(created), parseTime(updated)
	if transition.Valid {
		item.LastTransitionAt = parseTime(transition.String)
	}
	if next.Valid {
		item.NextRunAt = parseTime(next.String)
	}
	return item, nil
}

func (s *Store) UpdateMonitor(ctx context.Context, id, revision int64, input domain.Monitor) (domain.Monitor, error) {
	if id < 1 || revision < 1 {
		return domain.Monitor{}, errors.New("monitor ID and revision are required")
	}
	if input.Timezone == "" {
		input.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(input.Timezone); err != nil {
		return domain.Monitor{}, errors.New("timezone must be a valid IANA timezone")
	}
	next, err := nextSchedule(input.ScheduleKind, input.ScheduleValue, input.Timezone, time.Now().UTC())
	if err != nil {
		return domain.Monitor{}, err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE monitors SET name=?,schedule_kind=?,schedule_value=?,timezone=?,timeout_seconds=?,enabled=?,next_run_at=?,updated_at=?,revision=revision+1 WHERE id=? AND revision=?`, strings.TrimSpace(input.Name), input.ScheduleKind, input.ScheduleValue, input.Timezone, input.TimeoutSeconds, input.Enabled, formatTime(next), formatTime(time.Now().UTC()), id, revision)
	if err != nil {
		return domain.Monitor{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return domain.Monitor{}, ErrConflict
	}
	return s.GetMonitor(ctx, id)
}
func (s *Store) DeleteMonitor(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM monitors WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListMonitors(ctx context.Context, limit int) ([]domain.Monitor, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM monitors ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.Monitor
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		item, err := s.GetMonitor(ctx, id)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) ClaimDueMonitor(ctx context.Context, now time.Time) (domain.Monitor, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Monitor{}, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, `
		SELECT id FROM monitors WHERE enabled=1 AND next_run_at<=?
		ORDER BY next_run_at, id LIMIT 1`, formatTime(now)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Monitor{}, ErrNotFound
	}
	if err != nil {
		return domain.Monitor{}, err
	}
	item, err := s.GetMonitor(ctx, id)
	if err != nil {
		return domain.Monitor{}, err
	}
	next, err := nextSchedule(item.ScheduleKind, item.ScheduleValue, item.Timezone, now)
	if err != nil {
		return domain.Monitor{}, err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE monitors SET next_run_at=?, updated_at=? WHERE id=? AND next_run_at=?`,
		formatTime(next), formatTime(now), id, formatTime(item.NextRunAt))
	if err != nil {
		return domain.Monitor{}, err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return domain.Monitor{}, ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return domain.Monitor{}, err
	}
	item.NextRunAt = next
	return item, nil
}

func (s *Store) RecordMonitoringPoint(ctx context.Context, point domain.MonitoringPoint) error {
	state := point.State
	if state == "" {
		state = "offline"
	}
	now := point.CheckedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	oldState := ""
	oldFailures := 0
	if point.MonitorID != 0 {
		_ = tx.QueryRowContext(ctx, `
			SELECT last_state, consecutive_failures FROM monitors WHERE id=?`,
			point.MonitorID).Scan(&oldState, &oldFailures)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO monitoring_history(
			monitor_id, server_id, state, latency_ms, disk_percent, hostname, os, kernel,
			error_code, error_summary, checked_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nullableActorID(point.MonitorID), point.ServerID, state, point.LatencyMS,
		point.DiskPercent, point.Hostname, point.OS, point.Kernel, point.ErrorCode,
		truncate(point.ErrorSummary, 500), formatTime(now)); err != nil {
		return err
	}
	if point.MonitorID != 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE monitors SET
				consecutive_failures=CASE WHEN ?='online' THEN 0 ELSE consecutive_failures+1 END,
				last_transition_at=CASE WHEN last_state<>? THEN ? ELSE last_transition_at END,
				last_state=?, updated_at=?
			WHERE id=?`, state, state, formatTime(now), state, formatTime(now), point.MonitorID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	failures := 0
	if state != "online" {
		failures = oldFailures + 1
	}
	return s.evaluateAlerts(ctx, point, oldState, failures)
}

func (s *Store) MonitoringHistory(ctx context.Context, serverID, afterID int64, limit int) ([]domain.MonitoringPoint, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, monitor_id, server_id, state, latency_ms, disk_percent, hostname, os,
			kernel, error_code, error_summary, checked_at
		FROM monitoring_history WHERE server_id=? AND (?=0 OR id<?)
		ORDER BY id DESC LIMIT ?`, serverID, afterID, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.MonitoringPoint
	for rows.Next() {
		var item domain.MonitoringPoint
		var monitorID sql.NullInt64
		var disk sql.NullFloat64
		var checked string
		if err := rows.Scan(&item.ID, &monitorID, &item.ServerID, &item.State, &item.LatencyMS,
			&disk, &item.Hostname, &item.OS, &item.Kernel, &item.ErrorCode,
			&item.ErrorSummary, &checked); err != nil {
			return nil, err
		}
		if monitorID.Valid {
			item.MonitorID = monitorID.Int64
		}
		if disk.Valid {
			item.DiskPercent = disk.Float64
		}
		item.CheckedAt = parseTime(checked)
		result = append(result, item)
	}
	return result, rows.Err()
}

func nextSchedule(kind, value, timezone string, after time.Time) (time.Time, error) {
	switch kind {
	case "interval":
		interval, err := time.ParseDuration(value)
		if err != nil || interval < time.Minute || interval > 30*24*time.Hour {
			return time.Time{}, errors.New("monitor interval must be between 1m and 720h")
		}
		return after.Add(interval), nil
	case "cron":
		fields := strings.Fields(value)
		if len(fields) != 5 {
			return time.Time{}, errors.New("cron schedule must contain five fields")
		}
		location, err := time.LoadLocation(timezone)
		if err != nil {
			return time.Time{}, errors.New("timezone must be a valid IANA timezone")
		}
		// The scheduler intentionally supports the safe common five-field subset:
		// wildcards, exact values, comma lists, ranges, and */N steps.
		for candidate := after.In(location).Truncate(time.Minute).Add(time.Minute); candidate.Before(after.Add(366 * 24 * time.Hour)); candidate = candidate.Add(time.Minute) {
			if cronMatches(fields, candidate) {
				return candidate.UTC(), nil
			}
		}
		return time.Time{}, errors.New("cron schedule has no run time in the next year")
	default:
		return time.Time{}, errors.New("schedule kind must be interval or cron")
	}
}

func ValidateSchedule(kind, value, timezone string) error {
	if kind == "" || kind == "manual" {
		return nil
	}
	if timezone == "" {
		timezone = "UTC"
	}
	_, err := nextSchedule(kind, value, timezone, time.Now().UTC())
	return err
}

func cronMatches(fields []string, value time.Time) bool {
	values := []int{value.Minute(), value.Hour(), value.Day(), int(value.Month()), int(value.Weekday())}
	mins := []int{0, 0, 1, 1, 0}
	maxs := []int{59, 23, 31, 12, 6}
	for index := range fields {
		if !cronFieldMatches(fields[index], values[index], mins[index], maxs[index]) {
			return false
		}
	}
	return true
}

func cronFieldMatches(field string, value, min, max int) bool {
	for _, part := range strings.Split(field, ",") {
		step := 1
		base := part
		if before, after, ok := strings.Cut(part, "/"); ok {
			base = before
			parsed, err := strconv.Atoi(after)
			if err != nil || parsed < 1 {
				continue
			}
			step = parsed
		}
		start, end := min, max
		if base != "*" {
			if left, right, ok := strings.Cut(base, "-"); ok {
				start, _ = strconv.Atoi(left)
				end, _ = strconv.Atoi(right)
			} else {
				start, _ = strconv.Atoi(base)
				end = start
			}
		}
		if start >= min && end <= max && value >= start && value <= end && (value-start)%step == 0 {
			return true
		}
	}
	return false
}
