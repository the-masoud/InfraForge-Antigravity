package actions

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/logsafe"
	"github.com/infraforge/infraforge/internal/sshx"
)

var (
	ErrAuditPersistenceFailed = errors.New("fail closed: pre-execution audit log write failed")
	ErrPreconditionFailed     = errors.New("precondition check failed: target server disabled or resource unavailable")
	ErrSSHExecutionFailed     = errors.New("SSH remote command execution failed")
	ErrExecutionTimedOut      = errors.New("action execution timed out")
)

const maxStreamOutputBytes = 64 * 1024 // 64 KiB stream bound

// SSHRunner abstracts SSH execution for testing.
type SSHRunner interface {
	RunCommand(ctx context.Context, server domain.ServerSecret, command string) (sshx.CommandResult, error)
}

// ServerSecretLoader loads server secrets and vault credentials.
type ServerSecretLoader interface {
	GetServerSecret(ctx context.Context, serverID int64) (domain.ServerSecret, error)
}

// StoreAuditRecorder records durable pre-execution and post-execution audit events.
type StoreAuditRecorder interface {
	RecordActionExecution(ctx context.Context, actionID, requestID string, serverID int64, decisionID, intentDigest, nonce, status string) error
	UpdateActionExecutionState(ctx context.Context, actionID, status string, outcome *domain.ActionExecutionOutcome, verification *domain.VerificationOutcome, rollback *domain.RollbackStatus, stdoutCipher, stderrCipher string, exitCode int, failureReason string, auditLogID *int64) error
}

// Encryptor encrypts stdout/stderr ciphertext.
type Encryptor interface {
	Encrypt(plaintext []byte) (string, error)
}

// DefaultPreconditionChecker checks server availability prior to execution.
type DefaultPreconditionChecker struct {
	loader ServerSecretLoader
}

func NewPreconditionChecker(loader ServerSecretLoader) *DefaultPreconditionChecker {
	return &DefaultPreconditionChecker{loader: loader}
}

func (c *DefaultPreconditionChecker) CheckPreconditions(ctx context.Context, action domain.AuthorizedAction) error {
	req := action.Request()
	server, err := c.loader.GetServerSecret(ctx, req.Target.ServerID)
	if err != nil {
		return fmt.Errorf("%w: failed to fetch target server: %v", ErrPreconditionFailed, err)
	}
	if !server.Enabled {
		return fmt.Errorf("%w: target server ID %d is disabled", ErrPreconditionFailed, req.Target.ServerID)
	}
	// Validate parameter identity again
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
	if err := ValidateServiceName(serviceName); err != nil {
		return fmt.Errorf("%w: %v", ErrPreconditionFailed, err)
	}
	return nil
}

// ServiceActionExecutor implements actions.Executor for restart_service actions.
type ServiceActionExecutor struct {
	checker   PreconditionChecker
	sshRunner SSHRunner
	loader    ServerSecretLoader
	store     StoreAuditRecorder
	encryptor Encryptor
}

func NewExecutor(checker PreconditionChecker, runner SSHRunner, loader ServerSecretLoader, store StoreAuditRecorder, encryptor Encryptor) *ServiceActionExecutor {
	return &ServiceActionExecutor{
		checker:   checker,
		sshRunner: runner,
		loader:    loader,
		store:     store,
		encryptor: encryptor,
	}
}

func (e *ServiceActionExecutor) Execute(ctx context.Context, action domain.AuthorizedAction) (domain.ActionResult, error) {
	now := time.Now().UTC()
	decision := action.Decision()
	if !decision.Approved {
		return domain.ActionResult{}, fmt.Errorf("%w: authorization decision was not approved", ErrPolicyDenied)
	}
	if now.After(decision.ExpiresAt) {
		return domain.ActionResult{}, ErrApprovalExpired
	}

	req := action.Request()
	policy := action.Policy()

	// 1. Check preconditions
	if err := e.checker.CheckPreconditions(ctx, action); err != nil {
		return domain.ActionResult{}, err
	}

	// 2. Pre-execution audit logging (FAIL CLOSED)
	nonce := fmt.Sprintf("nonce-%d-%d", req.Target.ServerID, now.UnixNano())
	err := e.store.RecordActionExecution(ctx, action.ActionID(), req.RequestID, req.Target.ServerID, decision.DecisionID, decision.IntentDigest, nonce, "audit_persisting")
	if err != nil {
		return domain.ActionResult{}, fmt.Errorf("%w: %v", ErrAuditPersistenceFailed, err)
	}

	// 3. Load target server secret
	serverSecret, err := e.loader.GetServerSecret(ctx, req.Target.ServerID)
	if err != nil {
		_ = e.store.UpdateActionExecutionState(ctx, action.ActionID(), "failed", nil, nil, nil, "", "", -1, err.Error(), nil)
		return domain.ActionResult{}, fmt.Errorf("load server secret: %w", err)
	}

	// 4. Construct typed restart command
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
	if err := ValidateServiceName(serviceName); err != nil {
		_ = e.store.UpdateActionExecutionState(ctx, action.ActionID(), "failed", nil, nil, nil, "", "", -1, err.Error(), nil)
		return domain.ActionResult{}, err
	}
	command := fmt.Sprintf("/bin/systemctl restart %s", serviceName)

	// 5. Update state to executing
	_ = e.store.UpdateActionExecutionState(ctx, action.ActionID(), "executing", nil, nil, nil, "", "", -1, "", nil)

	// 6. Bounded timeout for SSH execution (60s default or policy deadline)
	timeout := 60 * time.Second
	if policy.MaxTimeout > 0 && policy.MaxTimeout < timeout {
		timeout = policy.MaxTimeout
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	startExec := time.Now().UTC()
	cmdResult, execErr := e.sshRunner.RunCommand(execCtx, serverSecret, command)
	finishExec := time.Now().UTC()

	// 7. Sanitize, redact, and truncate output streams
	stdoutRedacted := logsafe.RedactText(cmdResult.Stdout)
	stderrRedacted := logsafe.RedactText(cmdResult.Stderr)

	if len(stdoutRedacted) > maxStreamOutputBytes {
		stdoutRedacted = stdoutRedacted[:maxStreamOutputBytes] + "\n[truncated]"
	}
	if len(stderrRedacted) > maxStreamOutputBytes {
		stderrRedacted = stderrRedacted[:maxStreamOutputBytes] + "\n[truncated]"
	}

	stdoutCipher := ""
	stderrCipher := ""
	if e.encryptor != nil {
		stdoutCipher, _ = e.encryptor.Encrypt([]byte(stdoutRedacted))
		stderrCipher, _ = e.encryptor.Encrypt([]byte(stderrRedacted))
	}

	// Handle timeout & cancellation
	if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		outcome := domain.ActionExecutionTimedOut
		_ = e.store.UpdateActionExecutionState(ctx, action.ActionID(), "timed_out", &outcome, nil, nil, stdoutCipher, stderrCipher, cmdResult.ExitCode, "SSH command execution timed out", nil)
		return domain.ActionResult{
			ActionID:         action.ActionID(),
			RequestID:        req.RequestID,
			Outcome:          domain.ActionExecutionTimedOut,
			ExecutionSummary: "Execution timed out",
			ChangedState:     false,
			StartedAt:        startExec,
			FinishedAt:       finishExec,
		}, ErrExecutionTimedOut
	}

	if execErr != nil || cmdResult.ExitCode != 0 {
		outcome := domain.ActionExecutionFailed
		failReason := "command returned non-zero exit code"
		if execErr != nil {
			failReason = execErr.Error()
		}
		_ = e.store.UpdateActionExecutionState(ctx, action.ActionID(), "failed", &outcome, nil, nil, stdoutCipher, stderrCipher, cmdResult.ExitCode, failReason, nil)
		return domain.ActionResult{
			ActionID:         action.ActionID(),
			RequestID:        req.RequestID,
			Outcome:          domain.ActionExecutionFailed,
			ExecutionSummary: fmt.Sprintf("Command failed with exit code %d: %s", cmdResult.ExitCode, failReason),
			ChangedState:     false,
			StartedAt:        startExec,
			FinishedAt:       finishExec,
		}, fmt.Errorf("%w: exit code %d", ErrSSHExecutionFailed, cmdResult.ExitCode)
	}

	// 8. Execution succeeded
	outcome := domain.ActionExecutionSucceeded
	_ = e.store.UpdateActionExecutionState(ctx, action.ActionID(), "succeeded", &outcome, nil, nil, stdoutCipher, stderrCipher, 0, "", nil)

	return domain.ActionResult{
		ActionID:         action.ActionID(),
		RequestID:        req.RequestID,
		Outcome:          domain.ActionExecutionSucceeded,
		ExecutionSummary: fmt.Sprintf("Service %s restarted successfully", serviceName),
		ChangedState:     true,
		StartedAt:        startExec,
		FinishedAt:       finishExec,
	}, nil
}

// DummyEncryptor for testing.
type DummyEncryptor struct{}

func (d *DummyEncryptor) Encrypt(plaintext []byte) (string, error) {
	return string(plaintext), nil
}
