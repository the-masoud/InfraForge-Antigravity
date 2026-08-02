package store

import "context"

func (s *Store) Metrics(ctx context.Context) (map[string]int64, error) {
	result := make(map[string]int64)
	for name, query := range map[string]string{
		"servers_total":          `SELECT count(*) FROM servers WHERE archived_at IS NULL`,
		"servers_online":         `SELECT count(*) FROM servers WHERE archived_at IS NULL AND last_status='online'`,
		"monitors_total":         `SELECT count(*) FROM monitors WHERE enabled=1`,
		"job_runs_queued":        `SELECT count(*) FROM job_runs WHERE status='queued'`,
		"job_runs_running":       `SELECT count(*) FROM job_runs WHERE status='running'`,
		"job_runs_failed":        `SELECT count(*) FROM job_runs WHERE status IN ('failed','outcome_unknown')`,
		"approvals_pending":      `SELECT count(*) FROM approval_requests WHERE status='pending' AND expires_at>strftime('%Y-%m-%dT%H:%M:%fZ','now')`,
		"alerts_open":            `SELECT count(*) FROM alert_events WHERE status='open'`,
	} {
		var value int64
		if err := s.db.QueryRowContext(ctx, query).Scan(&value); err != nil {
			return nil, err
		}
		result[name] = value
	}
	return result, nil
}
