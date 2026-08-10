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

var ErrServerFactNotFound = errors.New("server fact not found")
var ErrStaleServerFact = errors.New("server fact collection is not newer than current knowledge")

const serverFactColumns = `id, server_id, category, name, value, value_type, version,
	source, metadata, collected_at, created_at, updated_at`

type serverFactScanner interface {
	Scan(...any) error
}

func (s *Store) CreateOrUpdateFact(ctx context.Context, fact domain.ServerFact) (domain.ServerFact, error) {
	fact.Category = strings.TrimSpace(fact.Category)
	fact.Name = strings.TrimSpace(fact.Name)
	fact.Version = strings.TrimSpace(fact.Version)
	fact.Source = strings.TrimSpace(fact.Source)
	fact.Metadata = strings.TrimSpace(fact.Metadata)
	fact.CollectedAt = fact.CollectedAt.UTC()
	fact.CreatedAt = time.Time{}
	fact.UpdatedAt = time.Time{}
	if err := domain.ValidateServerFact(fact); err != nil {
		return domain.ServerFact{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ServerFact{}, fmt.Errorf("begin server fact upsert: %w", err)
	}
	defer tx.Rollback()
	now := formatTime(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `
		INSERT INTO server_facts(
			server_id, category, name, value, value_type, version, source, metadata,
			collected_at, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(server_id, category, name) DO UPDATE SET
			value=excluded.value,
			value_type=excluded.value_type,
			version=excluded.version,
			source=excluded.source,
			metadata=excluded.metadata,
			collected_at=excluded.collected_at,
			updated_at=CASE WHEN excluded.updated_at < server_facts.created_at
				THEN server_facts.created_at ELSE excluded.updated_at END
		WHERE excluded.collected_at > server_facts.collected_at`,
		fact.ServerID, fact.Category, fact.Name, fact.Value, fact.ValueType,
		fact.Version, fact.Source, fact.Metadata, formatFactTime(fact.CollectedAt), now, now)
	if err != nil {
		return domain.ServerFact{}, fmt.Errorf("upsert server fact: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return domain.ServerFact{}, ErrStaleServerFact
	}

	stored, err := scanServerFact(tx.QueryRowContext(ctx,
		`SELECT `+serverFactColumns+` FROM server_facts WHERE server_id=? AND category=? AND name=?`,
		fact.ServerID, fact.Category, fact.Name))
	if err != nil {
		return domain.ServerFact{}, fmt.Errorf("reload server fact: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return domain.ServerFact{}, fmt.Errorf("commit server fact upsert: %w", err)
	}
	return stored, nil
}

// formatFactTime is fixed-width so SQLite's binary TEXT ordering remains
// chronological through nanosecond precision for atomic freshness upserts.
func formatFactTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func (s *Store) GetFact(ctx context.Context, serverID int64, category, name string) (domain.ServerFact, error) {
	category, name = strings.TrimSpace(category), strings.TrimSpace(name)
	if serverID < 1 || category == "" || name == "" {
		return domain.ServerFact{}, errors.New("server fact server_id, category, and name are required")
	}
	fact, err := scanServerFact(s.db.QueryRowContext(ctx,
		`SELECT `+serverFactColumns+` FROM server_facts WHERE server_id=? AND category=? AND name=?`,
		serverID, category, name))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ServerFact{}, ErrServerFactNotFound
	}
	return fact, err
}

func (s *Store) ListServerFacts(ctx context.Context, serverID int64) ([]domain.ServerFact, error) {
	if serverID < 1 {
		return nil, errors.New("server facts require a valid server_id")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+serverFactColumns+`
		FROM server_facts WHERE server_id=? ORDER BY category, name, id`, serverID)
	if err != nil {
		return nil, fmt.Errorf("list server facts: %w", err)
	}
	defer rows.Close()
	facts := make([]domain.ServerFact, 0)
	for rows.Next() {
		fact, err := scanServerFact(rows)
		if err != nil {
			return nil, err
		}
		facts = append(facts, fact)
	}
	return facts, rows.Err()
}

func (s *Store) ListServerFactsBounded(ctx context.Context, serverID int64, limit int) ([]domain.ServerFact, bool, error) {
	if serverID < 1 || limit < 1 || limit > 500 {
		return nil, false, errors.New("bounded server fact query is invalid")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+serverFactColumns+` FROM server_facts WHERE server_id=? ORDER BY category,name,id LIMIT ?`, serverID, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("list bounded server facts: %w", err)
	}
	defer rows.Close()
	facts := make([]domain.ServerFact, 0, limit+1)
	for rows.Next() {
		fact, scanErr := scanServerFact(rows)
		if scanErr != nil {
			return nil, false, scanErr
		}
		facts = append(facts, fact)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(facts) > limit
	if more {
		facts = facts[:limit]
	}
	return facts, more, nil
}

// FindServersByFact returns the server IDs that currently expose a category/name fact.
// It deliberately does not inspect or coerce the fact value.
func (s *Store) FindServersByFact(ctx context.Context, category, name string, limit int) ([]int64, error) {
	category, name = strings.TrimSpace(category), strings.TrimSpace(name)
	if category == "" || name == "" {
		return nil, errors.New("server fact category and name are required")
	}
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT server_id FROM server_facts
		WHERE category=? AND name=? ORDER BY server_id LIMIT ?`, category, name, limit)
	if err != nil {
		return nil, fmt.Errorf("find servers by fact: %w", err)
	}
	defer rows.Close()
	serverIDs := make([]int64, 0)
	for rows.Next() {
		var serverID int64
		if err := rows.Scan(&serverID); err != nil {
			return nil, err
		}
		serverIDs = append(serverIDs, serverID)
	}
	return serverIDs, rows.Err()
}

func scanServerFact(scanner serverFactScanner) (domain.ServerFact, error) {
	var fact domain.ServerFact
	var collectedAt, createdAt, updatedAt string
	if err := scanner.Scan(&fact.ID, &fact.ServerID, &fact.Category, &fact.Name, &fact.Value,
		&fact.ValueType, &fact.Version, &fact.Source, &fact.Metadata, &collectedAt,
		&createdAt, &updatedAt); err != nil {
		return domain.ServerFact{}, err
	}
	fact.CollectedAt = parseTime(collectedAt)
	fact.CreatedAt = parseTime(createdAt)
	fact.UpdatedAt = parseTime(updatedAt)
	if err := domain.ValidateServerFact(fact); err != nil {
		return domain.ServerFact{}, fmt.Errorf("validate stored server fact: %w", err)
	}
	return fact, nil
}
