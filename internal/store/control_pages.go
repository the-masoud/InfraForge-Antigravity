package store

import (
	"context"
	"database/sql"

	"github.com/infraforge/infraforge/internal/domain"
)

func descendingPageIDs(ctx context.Context, db *sql.DB, table, where string, args []any, cursor int64, limit int) ([]int64, bool, error) {
	limit = boundedPageLimit(limit)
	query := `SELECT id FROM ` + table + ` WHERE ` + where + ` AND (?=0 OR id<?) ORDER BY id DESC LIMIT ?`
	args = append(args, cursor, cursor, limit+1)
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}
	return ids, more, nil
}

func (s *Store) ListServiceTokensPage(ctx context.Context, cursor int64, limit int) ([]domain.ServiceToken, bool, error) {
	ids, more, err := descendingPageIDs(ctx, s.db, "service_tokens", "1=1", nil, cursor, limit)
	if err != nil {
		return nil, false, err
	}
	items := make([]domain.ServiceToken, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetServiceToken(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, nil
}

func (s *Store) ListPoliciesPage(ctx context.Context, cursor int64, limit int) ([]domain.Policy, bool, error) {
	ids, more, err := descendingPageIDs(ctx, s.db, "policies", "1=1", nil, cursor, limit)
	if err != nil {
		return nil, false, err
	}
	items := make([]domain.Policy, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetPolicy(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, nil
}

func (s *Store) ListApprovalsPage(ctx context.Context, status string, cursor int64, limit int) ([]domain.Approval, bool, error) {
	where, args := "1=1", []any(nil)
	if status != "" {
		where, args = "status=?", []any{status}
	}
	ids, more, err := descendingPageIDs(ctx, s.db, "approval_requests", where, args, cursor, limit)
	if err != nil {
		return nil, false, err
	}
	items := make([]domain.Approval, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetApproval(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, nil
}

func (s *Store) ListMonitorsPage(ctx context.Context, cursor int64, limit int) ([]domain.Monitor, bool, error) {
	ids, more, err := descendingPageIDs(ctx, s.db, "monitors", "1=1", nil, cursor, limit)
	if err != nil {
		return nil, false, err
	}
	items := make([]domain.Monitor, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetMonitor(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, nil
}

func (s *Store) ListJobsPage(ctx context.Context, cursor int64, limit int) ([]domain.Job, bool, error) {
	ids, more, err := descendingPageIDs(ctx, s.db, "jobs", "1=1", nil, cursor, limit)
	if err != nil {
		return nil, false, err
	}
	items := make([]domain.Job, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetJob(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, nil
}
