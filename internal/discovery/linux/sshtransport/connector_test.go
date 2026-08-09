package sshtransport

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/sshx"
)

type fakeCredentials struct {
	calls int
	err   error
}

func (provider *fakeCredentials) Resolve(context.Context, Target) (Credential, error) {
	provider.calls++
	return Credential{}, provider.err
}

func TestMissingHostTrustFailsBeforeCredentialOrNetworkAccess(t *testing.T) {
	credentials := &fakeCredentials{}
	connector, err := NewConnector(sshx.New(nil), credentials, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = connector.Connect(context.Background(), Target{ServerID: 1, Address: "example.invalid", Port: 22,
		Username: "infra", AuthType: domain.AuthPassword})
	if err == nil || credentials.calls != 0 {
		t.Fatalf("error=%v credential calls=%d", err, credentials.calls)
	}
}

func TestCredentialProviderErrorsAreSanitizedBeforeNetworkAccess(t *testing.T) {
	credentials := &fakeCredentials{err: errors.New("password super-secret")}
	connector, _ := NewConnector(sshx.New(nil), credentials, time.Second)
	_, err := connector.Connect(context.Background(), Target{ServerID: 1, Address: "example.invalid", Port: 22,
		Username: "infra", AuthType: domain.AuthPassword, HostFingerprint: "SHA256:pinned"})
	if err == nil || strings.Contains(err.Error(), "super-secret") || credentials.calls != 1 {
		t.Fatalf("error=%v credential calls=%d", err, credentials.calls)
	}
}

func TestConnectorErrorCategoriesRemainSecretFree(t *testing.T) {
	for _, err := range []error{ErrTargetPolicy, ErrHostIdentity, ErrAuthentication, ErrConnection} {
		if strings.Contains(strings.ToLower(err.Error()), "password") || strings.Contains(strings.ToLower(err.Error()), "secret") {
			t.Fatalf("unsafe connector error: %v", err)
		}
	}
}

func TestHostIdentityErrorIsSafeAndClassifiable(t *testing.T) {
	err := &HostIdentityError{Algorithm: "ssh-ed25519", Expected: "SHA256:expected", Presented: "SHA256:presented"}
	if !errors.Is(err, ErrHostIdentity) {
		t.Fatal("host identity diagnostic must retain the safe error category")
	}
	message := err.Error()
	for _, expected := range []string{"ssh-ed25519", "SHA256:expected", "SHA256:presented"} {
		if !strings.Contains(message, expected) {
			t.Fatalf("diagnostic missing %q: %s", expected, message)
		}
	}
}
