package sshtransport

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/sshx"
)

var (
	ErrTargetPolicy   = errors.New("SSH discovery target rejected by network policy")
	ErrHostIdentity   = errors.New("SSH discovery host identity verification failed")
	ErrAuthentication = errors.New("SSH discovery authentication failed")
	ErrConnection     = errors.New("SSH discovery connection failed")
)

type HostIdentityError struct {
	Algorithm string
	Expected  string
	Presented string
}

func (err *HostIdentityError) Error() string {
	return fmt.Sprintf("%s: presented %s %s; expected %s", ErrHostIdentity, err.Algorithm, err.Presented, err.Expected)
}

func (err *HostIdentityError) Unwrap() error { return ErrHostIdentity }

type Target struct {
	ServerID        int64
	Address         string
	Port            int
	Username        string
	AuthType        string
	HostFingerprint string
	AllowedNetworks []netip.Prefix
}

type Credential struct {
	Secret        string
	KeyPassphrase string
	Certificate   string
}

type CredentialProvider interface {
	Resolve(context.Context, Target) (Credential, error)
}

type Connector struct {
	manager     *sshx.Manager
	credentials CredentialProvider
	timeout     time.Duration
}

func NewConnector(manager *sshx.Manager, credentials CredentialProvider, operationTimeout time.Duration) (*Connector, error) {
	if manager == nil || credentials == nil {
		return nil, errors.New("SSH manager and credential provider are required")
	}
	if operationTimeout <= 0 || operationTimeout > time.Minute {
		return nil, errors.New("operation timeout must be positive and at most one minute")
	}
	return &Connector{manager: manager, credentials: credentials, timeout: operationTimeout}, nil
}

func (connector *Connector) Connect(ctx context.Context, target Target) (*Executor, error) {
	if err := validateTarget(target); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	credential, err := connector.credentials.Resolve(ctx, target)
	if err != nil {
		return nil, errors.New("resolve SSH credential failed")
	}
	if credential.Secret == "" && target.AuthType != domain.AuthSSHAgent {
		return nil, errors.New("SSH credential is empty")
	}
	resolved, err := controlpolicy.ResolveAllowedTarget(ctx, target.Address, target.AllowedNetworks)
	if err != nil {
		return nil, ErrTargetPolicy
	}
	server := domain.ServerSecret{Server: domain.Server{
		ID: target.ServerID, Host: resolved.String(), Port: target.Port, Username: target.Username,
		AuthType: target.AuthType, Enabled: true, HostFingerprint: target.HostFingerprint,
	}, Credential: credential.Secret, KeyPassphrase: credential.KeyPassphrase, Certificate: credential.Certificate}
	client, _, err := connector.manager.Connect(ctx, server)
	if err != nil {
		var mismatch *sshx.HostKeyMismatchError
		if errors.As(err, &mismatch) {
			return nil, &HostIdentityError{
				Algorithm: mismatch.Algorithm,
				Expected:  mismatch.Expected,
				Presented: mismatch.Presented,
			}
		}
		message := strings.ToLower(err.Error())
		switch {
		case strings.Contains(message, "host key mismatch"), strings.Contains(message, "host key is unapproved"):
			return nil, ErrHostIdentity
		case strings.Contains(message, "unable to authenticate"), strings.Contains(message, "no supported methods remain"):
			return nil, ErrAuthentication
		case strings.Contains(message, "connect to"):
			return nil, ErrConnection
		default:
			return nil, fmt.Errorf("verified SSH connection failed")
		}
	}
	return NewConnected(client, connector.timeout)
}

func validateTarget(target Target) error {
	if target.ServerID < 1 || strings.TrimSpace(target.Address) == "" || target.Port < 1 || target.Port > 65535 ||
		strings.TrimSpace(target.Username) == "" {
		return errors.New("invalid SSH discovery target")
	}
	if target.HostFingerprint == "" {
		return errors.New("pinned SSH host fingerprint is required")
	}
	if target.AuthType != domain.AuthPassword && target.AuthType != domain.AuthPrivateKey && target.AuthType != domain.AuthSSHAgent && target.AuthType != domain.AuthSSHCert {
		return errors.New("unsupported SSH authentication type")
	}
	return nil
}
