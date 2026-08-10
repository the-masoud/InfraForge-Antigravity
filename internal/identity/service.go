package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/store"
	"golang.org/x/crypto/argon2"
)

const (
	sessionLifetime    = 12 * time.Hour
	loginFailureLimit  = 5
	loginBlockDuration = 15 * time.Minute
)

var (
	ErrInvalidCredentials = errors.New("invalid username, password, or MFA code")
	ErrMFARequired        = errors.New("MFA verification required")
)

type Service struct {
	store         *store.Store
	mu            sync.Mutex
	activeTokens  map[int64]int
	loginFailures map[string]loginFailure
}

type loginFailure struct {
	Count        int
	BlockedUntil time.Time
}

type LoginResult struct {
	Actor               domain.Actor
	SessionToken        string
	CSRFToken           string
	ExpiresAt           time.Time
	MFAEnrollmentNeeded bool
}

type contextKey struct{}

func New(repository *store.Store) *Service {
	return &Service{
		store: repository, activeTokens: make(map[int64]int),
		loginFailures: make(map[string]loginFailure),
	}
}

func WithActor(ctx context.Context, actor domain.Actor) context.Context {
	return context.WithValue(ctx, contextKey{}, actor)
}

func ActorFromContext(ctx context.Context) (domain.Actor, bool) {
	actor, ok := ctx.Value(contextKey{}).(domain.Actor)
	return actor, ok
}

func (s *Service) BootstrapAdmin(
	ctx context.Context,
	username, displayName, password string,
) (domain.User, error) {
	count, err := s.store.UserCount(ctx)
	if err != nil {
		return domain.User{}, err
	}
	if count != 0 {
		return domain.User{}, errors.New("an administrator already exists")
	}
	if err := ValidatePassword(password); err != nil {
		return domain.User{}, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return domain.User{}, err
	}
	return s.store.CreateUser(ctx, username, displayName, hash, "administrator", false)
}

func (s *Service) Login(
	ctx context.Context,
	username, password, totpCode, sourceIP, userAgent string,
) (LoginResult, error) {
	failureKey := loginFailureKey(username, sourceIP)
	if s.loginBlocked(failureKey, time.Now().UTC()) {
		return LoginResult{}, ErrInvalidCredentials
	}
	record, err := s.store.GetUserByUsername(ctx, username)
	if err != nil || !record.User.Enabled || (!record.LockedUntil.IsZero() && record.LockedUntil.After(time.Now().UTC())) {
		s.recordLoginFailure(failureKey, time.Now().UTC())
		return LoginResult{}, ErrInvalidCredentials
	}
	if !VerifyPassword(record.PasswordHash, password) {
		_ = s.store.RecordLoginFailure(ctx, record.User.ID)
		s.recordLoginFailure(failureKey, time.Now().UTC())
		return LoginResult{}, ErrInvalidCredentials
	}
	secret, confirmed, err := s.store.TOTPSecret(ctx, record.User.ID)
	if err != nil {
		return LoginResult{}, err
	}
	mfaVerified := !record.User.MFARequired
	enrollmentNeeded := record.User.MFARequired && !confirmed
	if record.User.MFARequired && confirmed {
		if !ValidateTOTP(secret, totpCode, time.Now().UTC()) {
			_ = s.store.RecordLoginFailure(ctx, record.User.ID)
			s.recordLoginFailure(failureKey, time.Now().UTC())
			return LoginResult{}, ErrInvalidCredentials
		}
		mfaVerified = true
	}
	sessionToken, err := randomToken(32)
	if err != nil {
		return LoginResult{}, err
	}
	csrfToken, err := randomToken(24)
	if err != nil {
		return LoginResult{}, err
	}
	expiresAt := time.Now().UTC().Add(sessionLifetime)
	if err := s.store.CreateSession(ctx, record.User.ID, tokenHash(sessionToken), tokenHash(csrfToken),
		sourceIP, userAgent, mfaVerified, expiresAt); err != nil {
		return LoginResult{}, err
	}
	_ = s.store.RecordLoginSuccess(ctx, record.User.ID)
	s.clearLoginFailures(failureKey)
	actor, _, err := s.store.SessionActor(ctx, tokenHash(sessionToken), time.Now().UTC())
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{
		Actor: actor, SessionToken: sessionToken, CSRFToken: csrfToken,
		ExpiresAt: expiresAt, MFAEnrollmentNeeded: enrollmentNeeded,
	}, nil
}

func loginFailureKey(username, sourceIP string) string {
	if sourceIP = strings.TrimSpace(sourceIP); sourceIP != "" {
		return "ip:" + sourceIP
	}
	return "user:" + strings.ToLower(strings.TrimSpace(username))
}

func (s *Service) loginBlocked(key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	failure, ok := s.loginFailures[key]
	if !ok {
		return false
	}
	if !failure.BlockedUntil.IsZero() && failure.BlockedUntil.After(now) {
		return true
	}
	if !failure.BlockedUntil.IsZero() {
		delete(s.loginFailures, key)
	}
	return false
}

func (s *Service) recordLoginFailure(key string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	failure := s.loginFailures[key]
	failure.Count++
	if failure.Count >= loginFailureLimit {
		failure.BlockedUntil = now.Add(loginBlockDuration)
	}
	s.loginFailures[key] = failure
}

func (s *Service) clearLoginFailures(key string) {
	s.mu.Lock()
	delete(s.loginFailures, key)
	s.mu.Unlock()
}

func (s *Service) AuthenticateSession(
	ctx context.Context,
	rawToken string,
) (domain.Actor, string, error) {
	return s.store.SessionActor(ctx, tokenHash(rawToken), time.Now().UTC())
}

func (s *Service) AuthenticateServiceToken(
	ctx context.Context,
	rawToken, sourceIP string,
) (domain.Actor, error) {
	return s.store.AuthenticateServiceToken(ctx, rawToken, sourceIP)
}

func (s *Service) AcquireServiceToken(
	ctx context.Context,
	rawToken, sourceIP string,
) (domain.Actor, func(), error) {
	actor, err := s.store.AuthenticateServiceToken(ctx, rawToken, sourceIP)
	if err != nil {
		return domain.Actor{}, nil, err
	}
	token, err := s.store.GetServiceToken(ctx, actor.TokenID)
	if err != nil {
		return domain.Actor{}, nil, err
	}
	s.mu.Lock()
	if s.activeTokens[actor.TokenID] >= token.MaxConcurrency {
		s.mu.Unlock()
		return domain.Actor{}, nil, errors.New("service token concurrency limit reached")
	}
	s.activeTokens[actor.TokenID]++
	s.mu.Unlock()
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.mu.Lock()
			s.activeTokens[actor.TokenID]--
			if s.activeTokens[actor.TokenID] <= 0 {
				delete(s.activeTokens, actor.TokenID)
			}
			s.mu.Unlock()
		})
	}
	return actor, release, nil
}

func (s *Service) AuthenticateOAuthToken(ctx context.Context, rawToken string) (domain.Actor, error) {
	return s.store.AuthenticateOAuthToken(ctx, rawToken)
}

func (s *Service) RegisterOAuthClient(
	ctx context.Context,
	name string,
	redirectURIs []string,
) (string, error) {
	clientID, err := randomToken(24)
	if err != nil {
		return "", err
	}
	clientID = "ifc_" + clientID
	if err := s.store.RegisterOAuthClient(ctx, clientID, name, redirectURIs); err != nil {
		return "", err
	}
	return clientID, nil
}

func (s *Service) AuthorizeOAuth(
	ctx context.Context,
	actor domain.Actor,
	clientID, redirectURI, challenge, challengeMethod, scope string,
) (string, error) {
	requested, err := s.ValidateOAuthAuthorization(ctx, actor, clientID, redirectURI, challenge, challengeMethod, scope)
	if err != nil {
		return "", err
	}
	code, err := randomToken(32)
	if err != nil {
		return "", err
	}
	if err := s.store.CreateOAuthCode(ctx, tokenHash(code), clientID, actor.ID,
		redirectURI, challenge, strings.Join(requested, " "), time.Now().UTC().Add(5*time.Minute)); err != nil {
		return "", err
	}
	return code, nil
}

// ValidateOAuthAuthorization validates an interactive authorization request
// before InfraForge displays consent or redirects to the registered client.
func (s *Service) ValidateOAuthAuthorization(ctx context.Context, actor domain.Actor, clientID, redirectURI, challenge, challengeMethod, scope string) ([]string, error) {
	if actor.Type != "user" || !actor.MFAVerified {
		return nil, ErrMFARequired
	}
	if challengeMethod != "S256" || len(challenge) < 43 || len(challenge) > 128 {
		return nil, errors.New("PKCE S256 code challenge is required")
	}
	allowed, err := s.store.OAuthClientAllowsRedirect(ctx, clientID, redirectURI)
	if err != nil || !allowed {
		return nil, errors.New("invalid OAuth client or redirect URI")
	}
	requested := strings.Fields(scope)
	if len(requested) == 0 {
		for permission, permitted := range actor.Permissions {
			if permitted && permission != "*" {
				requested = append(requested, permission)
			}
		}
		sort.Strings(requested)
	}
	for _, permission := range requested {
		if !actor.Can(permission) {
			return nil, errors.New("requested OAuth scope is not permitted")
		}
	}
	return requested, nil
}

type OAuthTokenResult struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	Scope        string
}

func (s *Service) ExchangeOAuthCode(
	ctx context.Context,
	code, clientID, redirectURI, verifier string,
) (OAuthTokenResult, error) {
	record, err := s.store.ConsumeOAuthCode(ctx, tokenHash(code), verifier)
	if err != nil {
		return OAuthTokenResult{}, ErrInvalidCredentials
	}
	if record.ClientID != clientID || record.RedirectURI != redirectURI {
		return OAuthTokenResult{}, ErrInvalidCredentials
	}
	access, err := randomToken(32)
	if err != nil {
		return OAuthTokenResult{}, err
	}
	refresh, err := randomToken(40)
	if err != nil {
		return OAuthTokenResult{}, err
	}
	access = "ifo_" + access
	refresh = "ifr_" + refresh
	accessExpiry := time.Now().UTC().Add(time.Hour)
	if err := s.store.CreateOAuthTokens(ctx, access, refresh, record,
		accessExpiry, time.Now().UTC().Add(30*24*time.Hour)); err != nil {
		return OAuthTokenResult{}, err
	}
	return OAuthTokenResult{
		AccessToken: access, RefreshToken: refresh,
		ExpiresIn: int(time.Until(accessExpiry).Seconds()), Scope: record.Scope,
	}, nil
}

func (s *Service) RefreshOAuthToken(ctx context.Context, refreshToken, clientID string) (OAuthTokenResult, error) {
	if !strings.HasPrefix(refreshToken, "ifr_") || strings.TrimSpace(clientID) == "" {
		return OAuthTokenResult{}, ErrInvalidCredentials
	}
	access, err := randomToken(32)
	if err != nil {
		return OAuthTokenResult{}, err
	}
	refresh, err := randomToken(40)
	if err != nil {
		return OAuthTokenResult{}, err
	}
	access, refresh = "ifo_"+access, "ifr_"+refresh
	accessExpiry, refreshExpiry := time.Now().UTC().Add(time.Hour), time.Now().UTC().Add(30*24*time.Hour)
	record, err := s.store.RotateOAuthRefreshToken(ctx, refreshToken, clientID, access, refresh, accessExpiry, refreshExpiry)
	if err != nil {
		return OAuthTokenResult{}, ErrInvalidCredentials
	}
	return OAuthTokenResult{AccessToken: access, RefreshToken: refresh, ExpiresIn: int(time.Until(accessExpiry).Seconds()), Scope: record.Scope}, nil
}

func (s *Service) RevokeOAuthToken(ctx context.Context, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	err := s.store.RevokeOAuthToken(ctx, raw)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

func (s *Service) SaveOAuthConsent(ctx context.Context, actor domain.Actor, clientID, scope string) error {
	if actor.Type != "user" || actor.ID < 1 {
		return ErrInvalidCredentials
	}
	requested := strings.Fields(scope)
	for _, permission := range requested {
		if !actor.Can(permission) {
			return errors.New("requested OAuth scope is not permitted")
		}
	}
	return s.store.SaveOAuthConsent(ctx, actor.ID, clientID, strings.Join(requested, " "))
}

func (s *Service) OAuthConsentAllows(ctx context.Context, actor domain.Actor, clientID, scope string) (bool, error) {
	if actor.Type != "user" || actor.ID < 1 {
		return false, nil
	}
	return s.store.OAuthConsentAllows(ctx, actor.ID, clientID, strings.Fields(scope))
}

func (s *Service) Logout(ctx context.Context, rawToken string) error {
	return s.store.RevokeSession(ctx, tokenHash(rawToken))
}

func (s *Service) BeginTOTP(ctx context.Context, actor domain.Actor, issuer string) (string, string, error) {
	if actor.Type != "user" || actor.ID == 0 {
		return "", "", ErrInvalidCredentials
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	if err := s.store.SetTOTP(ctx, actor.ID, secret); err != nil {
		return "", "", err
	}
	label := url.QueryEscape(issuer + ":" + actor.Username)
	uri := fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		label, secret, url.QueryEscape(issuer))
	return secret, uri, nil
}

func (s *Service) ConfirmTOTP(ctx context.Context, actor domain.Actor, code string) error {
	secret, _, err := s.store.TOTPSecret(ctx, actor.ID)
	if err != nil {
		return err
	}
	if secret == "" || !ValidateTOTP(secret, code, time.Now().UTC()) {
		return ErrInvalidCredentials
	}
	return s.store.ConfirmTOTP(ctx, actor.ID)
}

func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=4$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash)), nil
}

func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var memory uint32
	var iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func ValidatePassword(password string) error {
	if len(password) < 14 {
		return errors.New("password must contain at least 14 characters")
	}
	if len(password) > 1024 {
		return errors.New("password is too long")
	}
	return nil
}

func ValidateTOTP(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for offset := int64(-1); offset <= 1; offset++ {
		if totpCode(secret, now.Unix()/30+offset) == code {
			return true
		}
	}
	return false
}

func totpCode(secret string, counter int64) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		return ""
	}
	message := make([]byte, 8)
	binary.BigEndian.PutUint64(message, uint64(counter))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(message)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0xf
	value := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}

func randomToken(bytes int) (string, error) {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func NewServiceToken() (string, error) {
	value, err := randomToken(32)
	if err != nil {
		return "", err
	}
	return "ift_" + value, nil
}

func tokenHash(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

func CSRFMatches(raw, expectedHash string) bool {
	actual := tokenHash(raw)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) == 1
}

func ParseTOTPCode(value string) (int, error) {
	return strconv.Atoi(strings.TrimSpace(value))
}
