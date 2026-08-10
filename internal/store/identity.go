package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type UserRecord struct {
	User         domain.User
	PasswordHash string
	LockedUntil  time.Time
}

func (s *Store) UserCount(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&count)
	return count, err
}

func (s *Store) CreateUser(
	ctx context.Context,
	username, displayName, passwordHash, role string,
	mfaRequired bool,
) (domain.User, error) {
	username = strings.TrimSpace(username)
	if username == "" || passwordHash == "" {
		return domain.User{}, errors.New("username and password hash are required")
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.User{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `
		INSERT INTO users(username, display_name, password_hash, mfa_required, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?)`, username, strings.TrimSpace(displayName), passwordHash, mfaRequired, now, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return domain.User{}, errors.New("username already exists")
		}
		return domain.User{}, err
	}
	userID, _ := result.LastInsertId()
	roleResult, err := tx.ExecContext(ctx, `
		INSERT INTO user_roles(user_id, role_id)
		SELECT ?, id FROM roles WHERE name=? COLLATE NOCASE`, userID, role)
	if err != nil {
		return domain.User{}, err
	}
	if affected, _ := roleResult.RowsAffected(); affected != 1 {
		return domain.User{}, fmt.Errorf("role %q does not exist", role)
	}
	if err := tx.Commit(); err != nil {
		return domain.User{}, err
	}
	return s.GetUser(ctx, userID)
}

func (s *Store) GetUser(ctx context.Context, id int64) (domain.User, error) {
	record, err := s.userRecord(ctx, `id=?`, id)
	return record.User, err
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (UserRecord, error) {
	return s.userRecord(ctx, `username=? COLLATE NOCASE`, strings.TrimSpace(username))
}

func (s *Store) userRecord(ctx context.Context, predicate string, value any) (UserRecord, error) {
	var record UserRecord
	var enabled, mfaRequired int
	var created, updated string
	var lastLogin, locked sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, username, display_name, password_hash, enabled, mfa_required,
			last_login_at, locked_until, created_at, updated_at, revision
		FROM users WHERE `+predicate, value).
		Scan(&record.User.ID, &record.User.Username, &record.User.DisplayName, &record.PasswordHash,
			&enabled, &mfaRequired, &lastLogin, &locked, &created, &updated, &record.User.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, ErrNotFound
	}
	if err != nil {
		return UserRecord{}, err
	}
	record.User.Enabled = enabled != 0
	record.User.MFARequired = mfaRequired != 0
	record.User.CreatedAt = parseTime(created)
	record.User.UpdatedAt = parseTime(updated)
	if lastLogin.Valid {
		record.User.LastLoginAt = parseTime(lastLogin.String)
	}
	if locked.Valid {
		record.LockedUntil = parseTime(locked.String)
	}
	record.User.Roles, err = s.userRoles(ctx, record.User.ID)
	return record, err
}

func (s *Store) userRoles(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id
		WHERE ur.user_id=? ORDER BY r.name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return nil, err
		}
		result = append(result, role)
	}
	return result, rows.Err()
}

func (s *Store) ListUsers(ctx context.Context) ([]domain.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	result := make([]domain.User, 0, len(ids))
	for _, id := range ids {
		user, err := s.GetUser(ctx, id)
		if err != nil {
			return nil, err
		}
		result = append(result, user)
	}
	return result, rows.Err()
}

func (s *Store) RecordLoginFailure(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE users SET failed_attempts=failed_attempts+1,
			locked_until=CASE WHEN failed_attempts+1>=5 THEN ? ELSE locked_until END,
			updated_at=? WHERE id=?`,
		formatTime(time.Now().UTC().Add(15*time.Minute)), formatTime(time.Now().UTC()), userID)
	return err
}

func (s *Store) RecordLoginSuccess(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE users SET failed_attempts=0, locked_until=NULL, last_login_at=?, updated_at=?
		WHERE id=?`, formatTime(time.Now().UTC()), formatTime(time.Now().UTC()), userID)
	return err
}

func (s *Store) CreateSession(
	ctx context.Context,
	userID int64,
	tokenHash, csrfHash, sourceIP, userAgent string,
	mfaVerified bool,
	expiresAt time.Time,
) error {
	now := formatTime(time.Now().UTC())
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions(user_id, token_hash, csrf_hash, source_ip, user_agent,
			mfa_verified, created_at, last_seen_at, expires_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, tokenHash, csrfHash, sourceIP, truncate(userAgent, 300), mfaVerified,
		now, now, formatTime(expiresAt))
	return err
}

func (s *Store) SessionActor(ctx context.Context, tokenHash string, now time.Time) (domain.Actor, string, error) {
	var actor domain.Actor
	var csrfHash, username, expires, lastSeen string
	var enabled, mfaVerified int
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.enabled, s.mfa_verified, s.csrf_hash, s.expires_at, s.last_seen_at
		FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.token_hash=? AND s.revoked_at IS NULL`, tokenHash).
		Scan(&actor.ID, &username, &enabled, &mfaVerified, &csrfHash, &expires, &lastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Actor{}, "", ErrNotFound
	}
	if err != nil {
		return domain.Actor{}, "", err
	}
	if enabled == 0 || !parseTime(expires).After(now) || now.Sub(parseTime(lastSeen)) > 30*time.Minute {
		return domain.Actor{}, "", ErrNotFound
	}
	actor.Type, actor.Username, actor.MFAVerified = "user", username, mfaVerified != 0
	actor.Permissions, err = s.userPermissions(ctx, actor.ID)
	if err != nil {
		return domain.Actor{}, "", err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at=? WHERE token_hash=?`,
		formatTime(now), tokenHash)
	return actor, csrfHash, nil
}

func (s *Store) userPermissions(ctx context.Context, userID int64) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT rp.permission FROM role_permissions rp
		JOIN user_roles ur ON ur.role_id=rp.role_id WHERE ur.user_id=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]bool)
	for rows.Next() {
		var permission string
		if err := rows.Scan(&permission); err != nil {
			return nil, err
		}
		result[permission] = true
	}
	return result, rows.Err()
}

func (s *Store) RevokeSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at=? WHERE token_hash=?`,
		formatTime(time.Now().UTC()), tokenHash)
	return err
}

func (s *Store) SetTOTP(ctx context.Context, userID int64, secret string) error {
	ciphertext, err := s.vault.Encrypt(secret)
	if err != nil {
		return err
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM mfa_factors WHERE user_id=? AND kind='totp'`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO mfa_factors(user_id, kind, secret_ciphertext, created_at)
		VALUES(?, 'totp', ?, ?)`, userID, ciphertext, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) TOTPSecret(ctx context.Context, userID int64) (string, bool, error) {
	var ciphertext string
	var confirmed sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT secret_ciphertext, confirmed_at FROM mfa_factors
		WHERE user_id=? AND kind='totp' ORDER BY id DESC LIMIT 1`, userID).
		Scan(&ciphertext, &confirmed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	secret, err := s.vault.Decrypt(ciphertext)
	return secret, confirmed.Valid, err
}

func (s *Store) ConfirmTOTP(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE mfa_factors SET confirmed_at=? WHERE user_id=? AND kind='totp'`,
		formatTime(time.Now().UTC()), userID)
	return err
}

func (s *Store) DisableUserMFA(ctx context.Context, username string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var userID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE username=? COLLATE NOCASE`,
		strings.TrimSpace(username)).Scan(&userID); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	now := formatTime(time.Now().UTC())
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET mfa_required=0, revision=revision+1, updated_at=? WHERE id=?`,
		now, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mfa_factors WHERE user_id=?`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL`,
		now, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CreateServiceToken(
	ctx context.Context,
	name, rawToken string,
	userID *int64,
	permissions []string,
	serverIDs []int64,
	sourceCIDRs []string,
	maxConcurrency int,
	expiresAt time.Time,
	legacy bool,
) (domain.ServiceToken, error) {
	hash := sha256.Sum256([]byte(rawToken))
	prefix := rawToken
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	permissionText := strings.Join(permissions, ",")
	serverParts := make([]string, 0, len(serverIDs))
	for _, id := range serverIDs {
		serverParts = append(serverParts, strconv.FormatInt(id, 10))
	}
	var expires any
	if !expiresAt.IsZero() {
		expires = formatTime(expiresAt)
	}
	if maxConcurrency < 1 {
		maxConcurrency = 4
	}
	if maxConcurrency > 32 {
		return domain.ServiceToken{}, errors.New("max concurrency cannot exceed 32")
	}
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO service_tokens(name, token_prefix, token_hash, user_id, permissions,
			server_scope, source_cidrs, max_concurrency, expires_at, legacy, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		name, prefix, hex.EncodeToString(hash[:]), userID, permissionText,
		strings.Join(serverParts, ","), strings.Join(sourceCIDRs, ","), maxConcurrency,
		expires, legacy, formatTime(time.Now().UTC()))
	if err != nil {
		return domain.ServiceToken{}, err
	}
	id, _ := result.LastInsertId()
	return s.GetServiceToken(ctx, id)
}

func (s *Store) GetServiceToken(ctx context.Context, id int64) (domain.ServiceToken, error) {
	var token domain.ServiceToken
	var permissions, servers, cidrs, created string
	var expires, lastUsed, revoked sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, token_prefix, permissions, server_scope, source_cidrs,
			max_concurrency, expires_at, last_used_at, revoked_at, legacy, created_at
		FROM service_tokens WHERE id=?`, id).
		Scan(&token.ID, &token.Name, &token.Prefix, &permissions, &servers, &cidrs,
			&token.MaxConcurrency, &expires, &lastUsed, &revoked, &token.Legacy, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ServiceToken{}, ErrNotFound
	}
	if err != nil {
		return domain.ServiceToken{}, err
	}
	token.Permissions = splitNonempty(permissions)
	token.SourceCIDRs = splitNonempty(cidrs)
	for _, item := range splitNonempty(servers) {
		if id, parseErr := strconv.ParseInt(item, 10, 64); parseErr == nil {
			token.ServerIDs = append(token.ServerIDs, id)
		}
	}
	token.CreatedAt = parseTime(created)
	if expires.Valid {
		token.ExpiresAt = parseTime(expires.String)
	}
	if lastUsed.Valid {
		token.LastUsedAt = parseTime(lastUsed.String)
	}
	if revoked.Valid {
		token.RevokedAt = parseTime(revoked.String)
	}
	return token, nil
}

func (s *Store) ListServiceTokens(ctx context.Context, limit int) ([]domain.ServiceToken, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM service_tokens ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.ServiceToken
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		item, err := s.GetServiceToken(ctx, id)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) RevokeServiceToken(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE service_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL`,
		formatTime(time.Now().UTC()), id)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RotateServiceToken(ctx context.Context, id int64, rawToken string) (domain.ServiceToken, error) {
	if strings.TrimSpace(rawToken) == "" {
		return domain.ServiceToken{}, errors.New("new token is required")
	}
	hash := sha256.Sum256([]byte(rawToken))
	prefix := rawToken
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ServiceToken{}, err
	}
	defer tx.Rollback()
	var name, permissions, servers, cidrs string
	var userID sql.NullInt64
	var maxConcurrency int
	var expires sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT name,user_id,permissions,server_scope,source_cidrs,max_concurrency,expires_at FROM service_tokens WHERE id=? AND revoked_at IS NULL`, id).Scan(&name, &userID, &permissions, &servers, &cidrs, &maxConcurrency, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ServiceToken{}, ErrNotFound
	}
	if err != nil {
		return domain.ServiceToken{}, err
	}
	now := formatTime(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `INSERT INTO service_tokens(name,token_prefix,token_hash,user_id,permissions,server_scope,source_cidrs,max_concurrency,expires_at,legacy,created_at) VALUES(?,?,?,?,?,?,?,?,?,0,?)`, name+" (rotated)", prefix, hex.EncodeToString(hash[:]), nullableNullInt64(userID), permissions, servers, cidrs, maxConcurrency, nullableNullString(expires), now)
	if err != nil {
		return domain.ServiceToken{}, err
	}
	newID, _ := result.LastInsertId()
	if _, err := tx.ExecContext(ctx, `UPDATE service_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, now, id); err != nil {
		return domain.ServiceToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ServiceToken{}, err
	}
	return s.GetServiceToken(ctx, newID)
}

func nullableNullInt64(value sql.NullInt64) any {
	if value.Valid {
		return value.Int64
	}
	return nil
}
func nullableNullString(value sql.NullString) any {
	if value.Valid {
		return value.String
	}
	return nil
}

func (s *Store) AuthenticateServiceToken(
	ctx context.Context,
	rawToken, sourceIP string,
) (domain.Actor, error) {
	hash := sha256.Sum256([]byte(rawToken))
	var id int64
	var permissions, servers, cidrs string
	var expires, revoked sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, permissions, server_scope, source_cidrs, expires_at, revoked_at
		FROM service_tokens WHERE token_hash=?`, hex.EncodeToString(hash[:])).
		Scan(&id, &permissions, &servers, &cidrs, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) || revoked.Valid ||
		(expires.Valid && !parseTime(expires.String).After(time.Now().UTC())) {
		return domain.Actor{}, ErrNotFound
	}
	if err != nil {
		return domain.Actor{}, err
	}
	if !sourceAllowed(sourceIP, splitNonempty(cidrs)) {
		return domain.Actor{}, ErrNotFound
	}
	actor := domain.Actor{
		Type: "token", ID: id, TokenID: id, Permissions: make(map[string]bool),
		ServerIDs: make(map[int64]bool), SourceIP: sourceIP,
	}
	for _, permission := range splitNonempty(permissions) {
		actor.Permissions[permission] = true
	}
	for _, item := range splitNonempty(servers) {
		if serverID, parseErr := strconv.ParseInt(item, 10, 64); parseErr == nil {
			actor.ServerIDs[serverID] = true
		}
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE service_tokens SET last_used_at=? WHERE id=?`,
		formatTime(time.Now().UTC()), id)
	return actor, nil
}

func (s *Store) ImportLegacyToken(ctx context.Context, rawToken string) error {
	if strings.TrimSpace(rawToken) == "" {
		return nil
	}
	hash := sha256.Sum256([]byte(rawToken))
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM service_tokens WHERE token_hash=?`,
		hex.EncodeToString(hash[:])).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	_, err := s.CreateServiceToken(ctx, "legacy environment MCP token", rawToken, nil,
		[]string{"servers.read", "operations.read", "operations.write", "jobs.read", "jobs.run"},
		nil, nil, 4, time.Now().UTC().Add(30*24*time.Hour), true)
	return err
}

func splitNonempty(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

func sourceAllowed(source string, cidrs []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	address, err := netip.ParseAddr(source)
	if err != nil {
		return false
	}
	for _, item := range cidrs {
		prefix, err := netip.ParsePrefix(item)
		if err == nil && prefix.Contains(address.Unmap()) {
			return true
		}
	}
	return false
}
