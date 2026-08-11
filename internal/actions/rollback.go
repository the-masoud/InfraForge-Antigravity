package actions

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/logsafe"
)

// StaticRollbackExecutor manages policy-approved, server-side static rollback execution.
type StaticRollbackExecutor struct {
	runner SSHRunner
	loader ServerSecretLoader
}

func NewRollbackExecutor(runner SSHRunner, loader ServerSecretLoader) *StaticRollbackExecutor {
	return &StaticRollbackExecutor{
		runner: runner,
		loader: loader,
	}
}

// ExecuteRollback executes a trusted static rollback command if declared in policy.
func (r *StaticRollbackExecutor) ExecuteRollback(ctx context.Context, action domain.AuthorizedAction, verification domain.ActionVerification) (domain.RollbackStatus, string, error) {
	policy := action.Policy()
	req := action.Request()

	// Rollback commands MUST be static and server-side defined in policy.
	// Dynamic user/payload-supplied rollback strings are rejected.
	if policy.Rollback == domain.RollbackOptional && policy.StaticRollbackCommand == "" {
		return domain.RollbackUnavailable, "no static rollback command declared in policy", nil
	}

	rollbackCmd := strings.TrimSpace(policy.StaticRollbackCommand)
	if rollbackCmd == "" {
		return domain.RollbackUnavailable, "no static rollback command available", nil
	}

	serverSecret, err := r.loader.GetServerSecret(ctx, req.Target.ServerID)
	if err != nil {
		return domain.RollbackAttemptedFailure, fmt.Sprintf("failed to load server secret: %v", err), err
	}

	// Bounded context timeout for rollback
	rbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	cmdResult, err := r.runner.RunCommand(rbCtx, serverSecret, rollbackCmd)
	if err != nil || cmdResult.ExitCode != 0 {
		failMsg := fmt.Sprintf("rollback command %q failed with exit code %d: %v", rollbackCmd, cmdResult.ExitCode, err)
		return domain.RollbackAttemptedFailure, logsafe.RedactText(failMsg), err
	}

	return domain.RollbackAttemptedSuccess, fmt.Sprintf("static rollback command %q succeeded", rollbackCmd), nil
}
