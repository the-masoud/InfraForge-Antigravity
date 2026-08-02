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
