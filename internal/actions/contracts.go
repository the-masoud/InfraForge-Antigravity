// Package actions defines contracts for future policy-controlled infrastructure
// actions. It contains no executor implementation or command representation.
package actions

import (
	"context"

	"github.com/infraforge/infraforge/internal/domain"
)

// PolicyValidator evaluates an untrusted action proposal against safety policy.
type PolicyValidator interface {
	ValidatePolicy(context.Context, domain.ActionRequest) (domain.ActionPolicy, error)
}

// Authorizer records a human or service authorization decision after policy
// validation. Authorization is deliberately separate from AI reasoning.
type Authorizer interface {
	Authorize(context.Context, domain.ActionRequest, domain.ActionPolicy) (domain.AuthorizationDecision, error)
}

// PreconditionChecker re-reads authoritative state immediately before future
// execution. A stale or failed precondition must prevent Execute from running.
type PreconditionChecker interface {
	CheckPreconditions(context.Context, domain.AuthorizedAction) error
}

// Executor accepts only a validated AuthorizedAction. It cannot accept an AI
// proposal directly. Future implementations must enforce limits and deadlines.
type Executor interface {
	Execute(context.Context, domain.AuthorizedAction) (domain.ActionResult, error)
}

// Verifier independently checks authoritative state after execution. Successful
// execution is not equivalent to resolving the original infrastructure problem.
type Verifier interface {
	Verify(context.Context, domain.AuthorizedAction, domain.ActionResult) (domain.ActionVerification, error)
}

// AuditRecorder is the future append-only action evidence boundary. Audit
// failure must be handled fail-closed by the future action workflow.
type AuditRecorder interface {
	RecordActionAudit(context.Context, domain.ActionAudit) error
}
