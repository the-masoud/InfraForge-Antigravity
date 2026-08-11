package actions

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

var (
	ErrServerLockBusy = errors.New("per-server mutation lock is busy")
	ErrMaxConcurrency = errors.New("global max concurrency limit reached")
	ErrEngineShutdown = errors.New("action engine is shutting down")
)

type EngineStore interface {
	StoreAuditRecorder
	SaveActionPolicy(ctx context.Context, policy domain.ActionPolicy) error
	GetActionPolicy(ctx context.Context, policyID string) (domain.ActionPolicy, error)
	CreateActionRequest(ctx context.Context, req domain.ActionRequest, requesterID, status string) error
	GetActionRequest(ctx context.Context, requestID string) (domain.ActionRequest, string, string, error)
	UpdateActionRequestStatus(ctx context.Context, requestID, status string) error
	SaveActionApproval(ctx context.Context, decision domain.AuthorizationDecision, requestID, policyID string) error
	IsServerAutonomousRemediationEnabled(ctx context.Context, serverID int64) (bool, error)
	RecoverPendingExecutions(ctx context.Context) ([]string, error)
}

// ActionEngine coordinates the full 5-stage controlled action execution pipeline.
type ActionEngine struct {
	validator  PolicyValidator
	authorizer Authorizer
	executor   Executor
	verifier   Verifier
	rollback   *StaticRollbackExecutor
	store      EngineStore

	maxGlobalConcurrency int
	activeWorkers        chan struct{}
	serverLocks          sync.Map // serverID -> *sync.Mutex
}

func NewActionEngine(validator PolicyValidator, authorizer Authorizer, executor Executor, verifier Verifier, rollback *StaticRollbackExecutor, store EngineStore, maxConcurrency int) *ActionEngine {
	if maxConcurrency <= 0 {
		maxConcurrency = 4
	}
	return &ActionEngine{
		validator:            validator,
		authorizer:           authorizer,
		executor:             executor,
		verifier:             verifier,
		rollback:             rollback,
		store:                store,
		maxGlobalConcurrency: maxConcurrency,
		activeWorkers:        make(chan struct{}, maxConcurrency),
	}
}

func (e *ActionEngine) getServerLock(serverID int64) *sync.Mutex {
	actual, _ := e.serverLocks.LoadOrStore(serverID, &sync.Mutex{})
	return actual.(*sync.Mutex)
}

// RecoverCrashedExecutions recovers in-flight actions after app restart to outcome_unknown.
func (e *ActionEngine) RecoverCrashedExecutions(ctx context.Context) (int, error) {
	pendingIDs, err := e.store.RecoverPendingExecutions(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, actionID := range pendingIDs {
		outcome := domain.ActionExecutionFailed
		verif := domain.VerificationFailed
		rollback := domain.RollbackUnavailable
		err := e.store.UpdateActionExecutionState(ctx, actionID, "outcome_unknown", &outcome, &verif, &rollback, "", "", -1, "process restart during in-flight action execution", nil)
		if err == nil {
			count++
		}
	}
	return count, nil
}

// SubmitAndExecute runs the complete controlled action pipeline with per-server serialization & concurrency limits.
func (e *ActionEngine) SubmitAndExecute(ctx context.Context, req domain.ActionRequest, requesterID, approverID, approvalReason string) (domain.ActionResult, domain.ActionVerification, error) {
	// 1. Acquire global worker concurrency token
	select {
	case e.activeWorkers <- struct{}{}:
		defer func() { <-e.activeWorkers }()
	default:
		return domain.ActionResult{}, domain.ActionVerification{}, ErrMaxConcurrency
	}

	// 2. Per-server mutation lock
	serverLock := e.getServerLock(req.Target.ServerID)
	if !serverLock.TryLock() {
		return domain.ActionResult{}, domain.ActionVerification{}, ErrServerLockBusy
	}
	defer serverLock.Unlock()

	// Overall pipeline context deadline (120s max)
	pipeCtx, pipeCancel := context.WithTimeout(ctx, 120*time.Second)
	defer pipeCancel()

	// 3. Policy validation
	policy, err := e.validator.ValidatePolicy(pipeCtx, req)
	if err != nil {
		_ = e.store.CreateActionRequest(pipeCtx, req, requesterID, "rejected")
		return domain.ActionResult{}, domain.ActionVerification{}, err
	}

	// Persist proposal
	if err := e.store.CreateActionRequest(pipeCtx, req, requesterID, "submitted"); err != nil {
		return domain.ActionResult{}, domain.ActionVerification{}, fmt.Errorf("persist request: %w", err)
	}

	// 4. Authorization Decision
	mode := policy.Mode
	if mode == "" {
		mode = domain.ActionPolicyHumanApproval
	}

	defaultAuth, ok := e.authorizer.(*DefaultAuthorizer)
	var decision domain.AuthorizationDecision
	if ok {
		decision, err = defaultAuth.AuthorizeDecision(pipeCtx, req, policy, requesterID, approverID, approvalReason, mode)
	} else {
		decision, err = e.authorizer.Authorize(pipeCtx, req, policy)
	}

	if err != nil {
		_ = e.store.UpdateActionRequestStatus(pipeCtx, req.RequestID, "rejected")
		return domain.ActionResult{}, domain.ActionVerification{}, err
	}

	if err := e.store.SaveActionApproval(pipeCtx, decision, req.RequestID, policy.PolicyID); err != nil {
		return domain.ActionResult{}, domain.ActionVerification{}, fmt.Errorf("persist approval: %w", err)
	}
	_ = e.store.UpdateActionRequestStatus(pipeCtx, req.RequestID, "authorized")

	// Construct AuthorizedAction
	actionID := fmt.Sprintf("act-%d-%d", req.Target.ServerID, time.Now().UnixNano())
	authorizedAction, err := domain.NewAuthorizedAction(actionID, req, policy, decision, time.Now().UTC())
	if err != nil {
		return domain.ActionResult{}, domain.ActionVerification{}, fmt.Errorf("construct authorized action: %w", err)
	}

	// 5. Execute action (with precondition check & fail-closed pre-audit)
	execResult, execErr := e.executor.Execute(pipeCtx, authorizedAction)
	if execErr != nil {
		_ = e.store.UpdateActionRequestStatus(pipeCtx, req.RequestID, "failed")
		return execResult, domain.ActionVerification{ActionID: actionID, Outcome: domain.VerificationFailed, Summary: execErr.Error()}, execErr
	}

	// 6. Post-action verification
	verification, _ := e.verifier.Verify(pipeCtx, authorizedAction, execResult)

	// 7. Trigger static rollback if verification failed or outcome unchanged/worse
	if verification.Outcome == domain.VerificationFailed || verification.Outcome == domain.VerificationUnchanged || verification.Outcome == domain.VerificationWorse {
		if e.rollback != nil {
			_ = e.store.UpdateActionExecutionState(pipeCtx, actionID, "rollback_executing", nil, nil, nil, "", "", -1, "", nil)
			rbStatus, rbMsg, _ := e.rollback.ExecuteRollback(pipeCtx, authorizedAction, verification)
			_ = e.store.UpdateActionExecutionState(pipeCtx, actionID, "failed", nil, &verification.Outcome, &rbStatus, "", "", -1, rbMsg, nil)
		}
	}

	_ = e.store.UpdateActionRequestStatus(pipeCtx, req.RequestID, "completed")
	return execResult, verification, nil
}
