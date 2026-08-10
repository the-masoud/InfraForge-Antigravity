package identity

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
)

func identityTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("i", 32))
	credentialVault, err := vault.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(context.Background(), dir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.Close() })
	return repository
}

func TestBootstrapAdminUsesPasswordOnly(t *testing.T) {
	ctx := context.Background()
	repository := identityTestStore(t)
	service := New(repository)
	const password = "correct-horse-battery-staple"
	user, err := service.BootstrapAdmin(ctx, "admin", "Administrator", password)
	if err != nil {
		t.Fatal(err)
	}
	record, err := repository.GetUserByUsername(ctx, "ADMIN")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(record.PasswordHash, password) || !strings.HasPrefix(record.PasswordHash, "$argon2id$") {
		t.Fatal("password was not stored as an Argon2id hash")
	}
	result, err := service.Login(ctx, user.Username, password, "", "127.0.0.1", "test")
	if err != nil || result.MFAEnrollmentNeeded || !result.Actor.MFAVerified {
		t.Fatalf("password-only login failed: result=%+v err=%v", result, err)
	}
}

func TestOptionalMFAAndCSRF(t *testing.T) {
	ctx := context.Background()
	repository := identityTestStore(t)
	service := New(repository)
	const password = "correct-horse-battery-staple"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	user, err := repository.CreateUser(ctx, "mfa-admin", "Administrator", hash, "administrator", true)
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.Login(ctx, user.Username, password, "", "127.0.0.1", "test")
	if err != nil || !first.MFAEnrollmentNeeded {
		t.Fatalf("first login: result=%+v err=%v", first, err)
	}
	secret, _, err := service.BeginTOTP(ctx, first.Actor, "InfraForge")
	if err != nil {
		t.Fatal(err)
	}
	code := totpCode(secret, time.Now().UTC().Unix()/30)
	if err := service.ConfirmTOTP(ctx, first.Actor, code); err != nil {
		t.Fatal(err)
	}
	if err := service.Logout(ctx, first.SessionToken); err != nil {
		t.Fatal(err)
	}
	second, err := service.Login(ctx, user.Username, password, code, "127.0.0.1", "test")
	if err != nil || !second.Actor.MFAVerified {
		t.Fatalf("MFA login failed: result=%+v err=%v", second, err)
	}
	_, csrfHash, err := service.AuthenticateSession(ctx, second.SessionToken)
	if err != nil {
		t.Fatal(err)
	}
	if !CSRFMatches(second.CSRFToken, csrfHash) || CSRFMatches("wrong", csrfHash) {
		t.Fatal("CSRF validation is incorrect")
	}
	if err := repository.DisableUserMFA(ctx, user.Username); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.AuthenticateSession(ctx, second.SessionToken); err == nil {
		t.Fatal("disabling MFA did not revoke existing sessions")
	}
	passwordOnly, err := service.Login(ctx, user.Username, password, "", "127.0.0.1", "test")
	if err != nil || passwordOnly.MFAEnrollmentNeeded || !passwordOnly.Actor.MFAVerified {
		t.Fatalf("login after disabling MFA failed: result=%+v err=%v", passwordOnly, err)
	}
}

func TestOAuthAuthorizationCodePKCE(t *testing.T) {
	ctx := context.Background()
	repository := identityTestStore(t)
	service := New(repository)
	user, err := repository.CreateUser(ctx, "viewer", "Viewer", "unused", "viewer", false)
	if err != nil {
		t.Fatal(err)
	}
	permissions := map[string]bool{"servers.read": true, "operations.read": true, "jobs.read": true}
	authenticated := struct {
		id int64
	}{user.ID}
	clientID, err := service.RegisterOAuthClient(ctx, "test client", []string{"http://127.0.0.1:9876/callback"})
	if err != nil {
		t.Fatal(err)
	}
	verifier := strings.Repeat("v", 64)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	code, err := service.AuthorizeOAuth(ctx,
		actorWithPermissions(authenticated.id, "viewer", permissions),
		clientID, "http://127.0.0.1:9876/callback", challenge, "S256", "servers.read jobs.read")
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.ExchangeOAuthCode(ctx, code, clientID,
		"http://127.0.0.1:9876/callback", verifier)
	if err != nil {
		t.Fatal(err)
	}
	tokenActor, err := service.AuthenticateOAuthToken(ctx, result.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !tokenActor.Can("servers.read") || tokenActor.Can("operations.write") {
		t.Fatalf("unexpected OAuth scopes: %+v", tokenActor.Permissions)
	}
	if _, err := service.ExchangeOAuthCode(ctx, code, clientID,
		"http://127.0.0.1:9876/callback", verifier); err == nil {
		t.Fatal("authorization code was reusable")
	}
	refreshed, err := service.RefreshOAuthToken(ctx, result.RefreshToken, clientID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RefreshOAuthToken(ctx, result.RefreshToken, clientID); err == nil {
		t.Fatal("rotated refresh token was reusable")
	}
	if _, err := service.AuthenticateOAuthToken(ctx, refreshed.AccessToken); err != nil {
		t.Fatal(err)
	}
	if err := service.RevokeOAuthToken(ctx, refreshed.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AuthenticateOAuthToken(ctx, refreshed.AccessToken); err == nil {
		t.Fatal("revocation did not invalidate the token family row")
	}
	if _, err := service.ValidateOAuthAuthorization(ctx, actorWithPermissions(authenticated.id, "viewer", permissions), clientID, "https://attacker.invalid/callback", challenge, "S256", "servers.read"); err == nil {
		t.Fatal("unregistered redirect URI passed pre-consent validation")
	}
}

func TestLoginThrottleAppliesToUnknownAccounts(t *testing.T) {
	ctx := context.Background()
	service := New(identityTestStore(t))
	for attempt := 0; attempt < loginFailureLimit; attempt++ {
		username := "missing-" + strconv.Itoa(attempt)
		if _, err := service.Login(ctx, username, "wrong-password", "", "192.0.2.10", "test"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d returned %v", attempt+1, err)
		}
	}
	key := loginFailureKey("MISSING", "192.0.2.10")
	if !service.loginBlocked(key, time.Now().UTC()) {
		t.Fatal("unknown-account login attempts were not throttled")
	}
	if service.loginBlocked(loginFailureKey("missing", "192.0.2.11"), time.Now().UTC()) {
		t.Fatal("login throttle leaked across source addresses")
	}
}

func actorWithPermissions(id int64, username string, permissions map[string]bool) domain.Actor {
	return domain.Actor{
		Type: "user", ID: id, Username: username, Permissions: permissions,
		MFAVerified: true,
	}
}
