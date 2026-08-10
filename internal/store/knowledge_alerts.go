package store

import (
	"context"
	"errors"

	"github.com/infraforge/infraforge/internal/domain"
)

func (s *Store) ListCurrentAlertEvidence(ctx context.Context, serverID int64, limit int) ([]domain.CurrentAlertEvidence, error) {
	if serverID < 1 {
		return nil, errors.New("current alert evidence requires a server")
	}
	if limit < 1 || limit > 128 {
		return nil, errors.New("current alert evidence limit must be between 1 and 128")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT i.id, r.severity, i.state, i.updated_at
		FROM alert_instances i
		JOIN alert_rule_definitions r ON r.id=i.rule_id AND r.server_id=i.server_id
		WHERE i.server_id=? AND r.enabled=1 AND i.state<>?
		ORDER BY i.updated_at DESC, i.id DESC LIMIT ?`, serverID, domain.AlertStateOK, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]domain.CurrentAlertEvidence, 0)
	for rows.Next() {
		var item domain.CurrentAlertEvidence
		var updated string
		if err := rows.Scan(&item.ID, &item.Severity, &item.State, &updated); err != nil {
			return nil, err
		}
		item.UpdatedAt = parseTime(updated)
		result = append(result, item)
	}
	return result, rows.Err()
}
