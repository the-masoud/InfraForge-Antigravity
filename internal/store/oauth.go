package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type OAuthCodeRecord struct {
	ClientID      string
	UserID        int64
	RedirectURI   string
	CodeChallenge string
	Scope         string
}

type OAuthRefreshRecord struct {
	ClientID string
	UserID   int64
	Scope    string
}

func (s *Store) ListOAuthClients(ctx context.Context, after int64, limit int) ([]domain.OAuthClient, bool, error) {
	limit = boundedPageLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id,client_id,name,redirect_uris,created_at,revoked_at FROM oauth_clients WHERE id>? ORDER BY id LIMIT ?`, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var items []domain.OAuthClient
	for rows.Next() {
		var item domain.OAuthClient
		var redirects, created string
		var revoked sql.NullString
		if err := rows.Scan(&item.ID, &item.ClientID, &item.Name, &redirects, &created, &revoked); err != nil {
			return nil, false, err
		}
		item.RedirectURIs = splitNonempty(redirects)
		item.CreatedAt = parseTime(created)
		if revoked.Valid {
			item.RevokedAt = parseTime(revoked.String)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(items) > limit
	if more {
		items = items[:limit]
	}
	return items, more, nil
}

func (s *Store) RegisterOAuthClient(
	ctx context.Context,
	clientID, name string,
	redirectURIs []string,
) error {
	if strings.TrimSpace(clientID) == "" || len(redirectURIs) == 0 {
		return errors.New("client ID and redirect URIs are required")
	}
	for _, uri := range redirectURIs {
		if strings.Contains(uri, ",") || strings.TrimSpace(uri) == "" {
			return errors.New("invalid redirect URI")
		}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oauth_clients(client_id, name, redirect_uris, created_at)
		VALUES (?, ?, ?, ?)`,
		clientID, truncate(name, 100), strings.Join(redirectURIs, ","), formatTime(time.Now().UTC()))
	return err
}

func (s *Store) OAuthClientAllowsRedirect(ctx context.Context, clientID, redirectURI string) (bool, error) {
	var redirects string
	var revoked sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT redirect_uris, revoked_at FROM oauth_clients WHERE client_id=?`,
		clientID).Scan(&redirects, &revoked)
	if errors.Is(err, sql.ErrNoRows) || revoked.Valid {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, candidate := range strings.Split(redirects, ",") {
		if candidate == redirectURI {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) CreateOAuthCode(
	ctx context.Context,
	codeHash, clientID string,
	userID int64,
	redirectURI, challenge, scope string,
	expiresAt time.Time,
) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oauth_codes(
			code_hash, client_id, user_id, redirect_uri, code_challenge, scope, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		codeHash, clientID, userID, redirectURI, challenge, scope, formatTime(expiresAt))
	return err
}

func (s *Store) ConsumeOAuthCode(
	ctx context.Context,
	codeHash, verifier string,
) (OAuthCodeRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OAuthCodeRecord{}, err
	}
	defer tx.Rollback()
	var item OAuthCodeRecord
	var expires string
	var used sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT client_id, user_id, redirect_uri, code_challenge, scope, expires_at, used_at
		FROM oauth_codes WHERE code_hash=?`, codeHash).
		Scan(&item.ClientID, &item.UserID, &item.RedirectURI, &item.CodeChallenge,
			&item.Scope, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthCodeRecord{}, ErrNotFound
	}
	if err != nil {
		return OAuthCodeRecord{}, err
	}
	if used.Valid || !parseTime(expires).After(time.Now().UTC()) {
		return OAuthCodeRecord{}, ErrNotFound
	}
	challenge := sha256.Sum256([]byte(verifier))
	if base64.RawURLEncoding.EncodeToString(challenge[:]) != item.CodeChallenge {
		return OAuthCodeRecord{}, ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE oauth_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL`,
		formatTime(time.Now().UTC()), codeHash); err != nil {
		return OAuthCodeRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return OAuthCodeRecord{}, err
	}
	return item, nil
}

func (s *Store) CreateOAuthTokens(
	ctx context.Context,
	accessToken, refreshToken string,
	code OAuthCodeRecord,
	accessExpiresAt, refreshExpiresAt time.Time,
) error {
	accessHash := sha256.Sum256([]byte(accessToken))
	refreshHash := sha256.Sum256([]byte(refreshToken))
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oauth_tokens(
			access_hash, refresh_hash, client_id, user_id, scope,
			access_expires_at, refresh_expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		hex.EncodeToString(accessHash[:]), hex.EncodeToString(refreshHash[:]), code.ClientID,
		code.UserID, code.Scope, formatTime(accessExpiresAt), formatTime(refreshExpiresAt),
		formatTime(time.Now().UTC()))
	return err
}

func (s *Store) AuthenticateOAuthToken(ctx context.Context, rawToken string) (domain.Actor, error) {
	hash := sha256.Sum256([]byte(rawToken))
	var tokenID, userID int64
	var scope, expires string
	var revoked sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, scope, access_expires_at, revoked_at
		FROM oauth_tokens WHERE access_hash=?`, hex.EncodeToString(hash[:])).
		Scan(&tokenID, &userID, &scope, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Actor{}, ErrNotFound
	}
	if err != nil {
		return domain.Actor{}, err
	}
	if revoked.Valid || !parseTime(expires).After(time.Now().UTC()) {
		return domain.Actor{}, ErrNotFound
	}
	user, err := s.GetUser(ctx, userID)
	if err != nil || !user.Enabled {
		return domain.Actor{}, ErrNotFound
	}
	permissions, err := s.userPermissions(ctx, userID)
	if err != nil {
		return domain.Actor{}, err
	}
	scoped := make(map[string]bool)
	for _, requested := range strings.Fields(scope) {
		if permissions[requested] {
			scoped[requested] = true
		}
	}
	return domain.Actor{
		Type: "oauth", ID: userID, Username: user.Username, TokenID: tokenID,
		Permissions: scoped, MFAVerified: true,
	}, nil
}

func (s *Store) RotateOAuthRefreshToken(ctx context.Context, rawRefresh, clientID, newAccess, newRefresh string, accessExpiresAt, refreshExpiresAt time.Time) (OAuthRefreshRecord, error) {
	oldHash := sha256.Sum256([]byte(rawRefresh))
	accessHash := sha256.Sum256([]byte(newAccess))
	refreshHash := sha256.Sum256([]byte(newRefresh))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OAuthRefreshRecord{}, err
	}
	defer tx.Rollback()
	var record OAuthRefreshRecord
	var refreshExpires string
	var revoked, rotated sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT client_id,user_id,scope,refresh_expires_at,revoked_at,rotated_at FROM oauth_tokens WHERE refresh_hash=?`, hex.EncodeToString(oldHash[:])).Scan(&record.ClientID, &record.UserID, &record.Scope, &refreshExpires, &revoked, &rotated)
	if errors.Is(err, sql.ErrNoRows) || revoked.Valid || rotated.Valid || record.ClientID != clientID || !parseTime(refreshExpires).After(time.Now().UTC()) {
		return OAuthRefreshRecord{}, ErrNotFound
	}
	if err != nil {
		return OAuthRefreshRecord{}, err
	}
	var enabled int
	if err := tx.QueryRowContext(ctx, `SELECT enabled FROM users WHERE id=?`, record.UserID).Scan(&enabled); err != nil || enabled == 0 {
		return OAuthRefreshRecord{}, ErrNotFound
	}
	now := formatTime(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `UPDATE oauth_tokens SET rotated_at=?,replaced_by_hash=? WHERE refresh_hash=? AND rotated_at IS NULL AND revoked_at IS NULL`, now, hex.EncodeToString(refreshHash[:]), hex.EncodeToString(oldHash[:]))
	if err != nil {
		return OAuthRefreshRecord{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return OAuthRefreshRecord{}, ErrConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO oauth_tokens(access_hash,refresh_hash,client_id,user_id,scope,access_expires_at,refresh_expires_at,created_at) VALUES(?,?,?,?,?,?,?,?)`, hex.EncodeToString(accessHash[:]), hex.EncodeToString(refreshHash[:]), record.ClientID, record.UserID, record.Scope, formatTime(accessExpiresAt), formatTime(refreshExpiresAt), now)
	if err != nil {
		return OAuthRefreshRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return OAuthRefreshRecord{}, err
	}
	return record, nil
}

func (s *Store) RevokeOAuthToken(ctx context.Context, raw string) error {
	hash := sha256.Sum256([]byte(raw))
	encoded := hex.EncodeToString(hash[:])
	result, err := s.db.ExecContext(ctx, `UPDATE oauth_tokens SET revoked_at=? WHERE (access_hash=? OR refresh_hash=?) AND revoked_at IS NULL`, formatTime(time.Now().UTC()), encoded, encoded)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SaveOAuthConsent(ctx context.Context, userID int64, clientID, scope string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO oauth_consents(user_id,client_id,scope,granted_at,revoked_at) VALUES(?,?,?,?,NULL) ON CONFLICT(user_id,client_id) DO UPDATE SET scope=excluded.scope,granted_at=excluded.granted_at,revoked_at=NULL`, userID, clientID, scope, formatTime(time.Now().UTC()))
	return err
}

func (s *Store) OAuthConsentAllows(ctx context.Context, userID int64, clientID string, requested []string) (bool, error) {
	var scope string
	var revoked sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT scope,revoked_at FROM oauth_consents WHERE user_id=? AND client_id=?`, userID, clientID).Scan(&scope, &revoked)
	if errors.Is(err, sql.ErrNoRows) || revoked.Valid {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	allowed := map[string]bool{}
	for _, p := range strings.Fields(scope) {
		allowed[p] = true
	}
	for _, p := range requested {
		if !allowed[p] {
			return false, nil
		}
	}
	return true, nil
}

func (s *Store) RevokeOAuthClient(ctx context.Context, clientID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := formatTime(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `UPDATE oauth_clients SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL`, now, clientID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE oauth_tokens SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL`, now, clientID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE oauth_consents SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL`, now, clientID); err != nil {
		return err
	}
	return tx.Commit()
}
