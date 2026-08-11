package actions

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

// ServiceStatusChecker checks remote service active status via SSH.
type ServiceStatusChecker interface {
	CheckServiceStatus(ctx context.Context, serverID int64, serviceName string) (bool, string, error)
}

// DefaultVerifier implements actions.Verifier.
type DefaultVerifier struct {
	runner SSHRunner
	loader ServerSecretLoader
}

func NewVerifier(runner SSHRunner, loader ServerSecretLoader) *DefaultVerifier {
	return &DefaultVerifier{
		runner: runner,
		loader: loader,
	}
}

func (v *DefaultVerifier) Verify(ctx context.Context, action domain.AuthorizedAction, result domain.ActionResult) (domain.ActionVerification, error) {
	now := time.Now().UTC()
	req := action.Request()

	if result.Outcome != domain.ActionExecutionSucceeded {
		return domain.ActionVerification{
			ActionID:   action.ActionID(),
			Outcome:    domain.VerificationFailed,
			Summary:    fmt.Sprintf("Execution outcome %s failed, verification skipped", result.Outcome),
			VerifiedAt: now,
		}, nil
	}

	serviceName := ""
	for _, p := range req.Parameters {
		if p.Name == "service_name" {
			serviceName = p.Value
			break
		}
	}
	if serviceName == "" && req.Target.Resource != "" {
		serviceName = req.Target.Resource
	}

	serverSecret, err := eLoader(v.loader, ctx, req.Target.ServerID)
	if err != nil {
		return domain.ActionVerification{
			ActionID:   action.ActionID(),
			Outcome:    domain.VerificationFailed,
			Summary:    fmt.Sprintf("Failed to load server secret for verification: %v", err),
			VerifiedAt: now,
		}, err
	}

	// Run systemctl is-active serviceName
	cmd := fmt.Sprintf("/bin/systemctl is-active %s", serviceName)
	cmdResult, execErr := v.runner.RunCommand(ctx, serverSecret, cmd)

	if execErr == nil && cmdResult.ExitCode == 0 && strings.TrimSpace(cmdResult.Stdout) == "active" {
		return domain.ActionVerification{
			ActionID:   action.ActionID(),
			Outcome:    domain.VerificationResolved,
			Summary:    fmt.Sprintf("Service %s independently verified active", serviceName),
			VerifiedAt: now,
		}, nil
	}

	return domain.ActionVerification{
		ActionID:   action.ActionID(),
		Outcome:    domain.VerificationUnchanged,
		Summary:    fmt.Sprintf("Service %s verification returned exit code %d (stdout: %s, stderr: %s)", serviceName, cmdResult.ExitCode, strings.TrimSpace(cmdResult.Stdout), strings.TrimSpace(cmdResult.Stderr)),
		VerifiedAt: now,
	}, nil
}

func eLoader(loader ServerSecretLoader, ctx context.Context, serverID int64) (domain.ServerSecret, error) {
	if loader == nil {
		return domain.ServerSecret{}, fmt.Errorf("loader is nil")
	}
	return loader.GetServerSecret(ctx, serverID)
}
