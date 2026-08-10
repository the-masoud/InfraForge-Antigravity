# Phase 7 Controlled Action Authorization and Execution Specification

## 1. Purpose

This document provides the authoritative implementation contract and design specification for **Phase 7: Controlled Action Authorization and Runtime Execution** in InfraForge. It defines the architecture, state machine, safety boundaries, threat model, persistence requirements, API contracts, test matrix, acceptance criteria, definition of done, and phased implementation roadmap required to activate policy-controlled infrastructure remediation safely without compromising security.

---

## 2. Authoritative Repository-Defined Phase 7 Scope

Repository documentation explicitly defines Phase 7 scope across multiple core architectural files:

- **Controlled Action Execution**: Wiring the abstract `internal/actions` contracts (`PolicyValidator`, `Authorizer`, `PreconditionChecker`, `Executor`, `Verifier`, `AuditRecorder`) into the application runtime.
- **Controlled Remediation**: Executing explicit, typed remediation operations (starting with `restart_service`) against target Linux servers over SSH.
- **Automatic Action Trigger Evaluation**: Evaluating authoritative monitoring alerts, health checks, and log intelligence evidence against user-defined, fail-closed policy rules to generate `ActionRequest` proposals.
- **Independent Post-Execution Verification**: Recollecting authoritative server state immediately after execution to verify whether the underlying operational problem was resolved, improved, unchanged, or degraded.
- **Bounded Rollback Operations**: Executing pre-registered, policy-approved rollback procedures when post-action verification fails or execution produces an unrecoverable failure state.
- **Controlled Autonomous Mutation**: Enabling policy-restricted autonomous remediation for approved, low-risk, single-target operations under strict blast-radius, rate-limit, and opt-in constraints.

---

## 3. Source References for Phase 7 Scope

The Phase 7 scope is established by evidence found in the following repository documents:

1. [docs/phase6-continuous-knowledge.md](file:///c:/Users/M.Zeynali/Documents/InfraForge-Antigravity/docs/phase6-continuous-knowledge.md#L33-L35):
   > "Runtime controlled remediation, policy-to-executor wiring, automatic action execution, rollback execution, and autonomous infrastructure mutation belong to Phase 7. Phase 6 does not activate the existing action contracts."
2. [README.md](file:///c:/Users/M.Zeynali/Documents/InfraForge-Antigravity/README.md#L1761-L1762):
   > "Runtime controlled remediation, action authorization/execution, rollback, and autonomous mutation are explicitly Phase 7 and remain inactive."
3. [docs/infrastructure-intelligence-architecture.md](file:///c:/Users/M.Zeynali/Documents/InfraForge-Antigravity/docs/infrastructure-intelligence-architecture.md#L123-L143):
   > "Phase 7 owns controlled action execution, policy-to-executor wiring, automatic action trigger evaluation, and rollback operations."
4. [internal/actions/contracts.go](file:///c:/Users/M.Zeynali/Documents/InfraForge-Antigravity/internal/actions/contracts.go#L1-L3):
   > "Package actions defines contracts for future policy-controlled infrastructure actions. It contains no executor implementation or command representation."

---

## 4. Approved Design Decisions

The following architectural and policy decisions are **APPROVED DESIGN DECISIONS** for Phase 7 implementation:

1. **Autonomous Remediation Controls**:
   - **DISABLED BY DEFAULT**. Absence of explicit opt-in means DENY.
   - Future autonomous execution may occur ONLY when ALL applicable controls pass:
     - Target server explicitly opted in (`autonomous_remediation_enabled = 1` in `servers` table).
     - Policy explicitly permits `policy_autonomous` mode for the target environment and action risk.
     - Action type explicitly eligible for autonomy.
     - Authentication, authorization, server scope, CIDR safety, SSH host-key verification, preconditions, pre-execution audit logging, bounded execution, post-execution verification, and final durable audit all pass cleanly.
   - **AI/Reasoning Prohibition**: AI models and reasoning prompts MUST NOT be able to enable autonomous mode, modify server opt-in toggles, modify policy eligibility, approve their own execution, bypass approval/policy/audit boundaries, or invoke the executor directly.

2. **Rollback Specification & Trust Boundary**:
   - Rollback definitions MUST be trusted, typed, predefined, server-side controlled, and associated statically with a trusted policy/action definition in the repository database.
   - Rollback executable strings MUST NOT be dynamically supplied by `ActionRequest`, HTTP request bodies, MCP tool parameters, AI reasoning output, free-form user input, or untrusted payload data.
   - The runtime must NEVER invent or hallucinate a rollback command.
   - When no safe deterministic rollback procedure exists, `RollbackStatus` `rollback_not_available` is valid and mandatory.
   - Rollback execution must pass the exact same pre-audit, CIDR, host-key, and timeout safety controls as the primary action.

3. **Approved Initial Executable Mutation Surface**:
   - The INITIAL executable mutating action type is **`restart_service` ONLY**.
   - `rotate_logs` and `truncate_temp_files` are deferred to later sub-phases. `collect_diagnostics` is read-only and remains on diagnostic paths.
   - `restart_service` is defined as a strictly typed action (`ActionType` = `"restart_service"`, requiring parameter `"service_name"`). It MUST NEVER become an arbitrary shell escape hatch.
   - Initial Stage 1–4 execution MUST require explicit human approval (`human_approval` or `multi_person_approval`). Autonomous `restart_service` is disabled in Stage 1 and may only be enabled in Stage 5 after all autonomous safety controls have been tested.

4. **Repository Baseline Versioning**:
   - Repository baseline milestone: **Phase 6** (`phase-6-complete` commit `06dd507`).
   - SQLite Schema Version: **`12`**.
   - Binary Source Version: **`dev`** (defined as `var version = "dev"` in `cmd/infraforge/main.go`). Build pipelines may override this at compile time via `-ldflags "-X main.version=0.6.0"`.

---

## 5. Explicit Non-Goals

The following capabilities are explicitly **out of scope** for Phase 7:

- Unrestricted, free-form arbitrary shell string execution by AI models or automated triggers.
- Multi-server group mutations, broadcast playbook execution, or distributed multi-node orchestration.
- Autonomous execution of high-risk or destructive infrastructure changes without human multi-person approval.
- Bypassing pre-execution audit logging, SSH host-key verification, or destination CIDR checks.
- Direct execution of AI model recommendations without passing through policy validation and authorization.

---

## 6. Existing Phase 1–6 Foundations Reused by Phase 7

Phase 7 builds directly upon existing, production-tested components without duplicate implementation:

- **`internal/vault`**: AES-256-GCM master-key credential decryption for SSH access.
- **`internal/sshx`**: Pinned SSH host-key verification, destination CIDR validation, DNS rebinding checks, and structured command execution.
- **`internal/policy`**: Target CIDR checking, executable allowlists, approval payload digest verification, and separation of duties.
- **`internal/jobs`**: Background scheduler leases, per-server mutation serialization locks, job execution timeouts, and cancellation.
- **`internal/store`**: SQLite database with WAL mode, foreign key enforcement, busy timeout, and verified schema migrations (Schema 12 baseline).
- **`internal/identity`**: RBAC permissions, Argon2id passwords, session tokens, and OAuth 2.0 PKCE authentication.
- **`internal/logsafe`**: Structured log redaction for private keys, credentials, and sensitive tokens.

---

## 7. Existing `internal/actions` Contracts

The `internal/actions/contracts.go` package defines six core Go interfaces:

```go
type PolicyValidator interface {
    ValidatePolicy(context.Context, domain.ActionRequest) (domain.ActionPolicy, error)
}

type Authorizer interface {
    Authorize(context.Context, domain.ActionRequest, domain.ActionPolicy) (domain.AuthorizationDecision, error)
}

type PreconditionChecker interface {
    CheckPreconditions(context.Context, domain.AuthorizedAction) error
}

type Executor interface {
    Execute(context.Context, domain.AuthorizedAction) (domain.ActionResult, error)
}

type Verifier interface {
    Verify(context.Context, domain.AuthorizedAction, domain.ActionResult) (domain.ActionVerification, error)
}

type AuditRecorder interface {
    RecordActionAudit(context.Context, domain.ActionAudit) error
}
```

---

## 8. Current Wiring Gaps

While interface definitions exist in `internal/actions/contracts.go`, the following wiring gaps exist in current Phase 6 production code:

1. **No Executor Implementation**: No Go struct implements `actions.Executor` using `sshx.Runner`.
2. **No Precondition or Verifier Implementation**: Precondition checking and post-execution verification services do not exist.
3. **No Database Tables**: No SQLite tables exist to store action requests, authorization decisions, action execution states, or verification results.
4. **No API or MCP Surfaces**: No REST API routes or MCP tools exist to submit, approve, execute, or inspect Phase 7 actions.
5. **No Runtime Pipeline**: The HTTP handlers, job scheduler, and reasoning engine do not wire `internal/actions` contracts into runtime request paths.

---

## 9. Security Invariants

Phase 7 MUST strictly preserve all 24 security invariants:

1. **Mutation Deny-by-Default**: Every remote action is denied unless an explicit matching policy allows it.
2. **Authentication Enforcement**: Every action request must originate from an authenticated session, service token, or validated trigger.
3. **RBAC Permission Scoping**: Requires dedicated permissions (`actions.request`, `actions.approve`, `actions.execute`, `actions.read`).
4. **Server-Scoped Authorization**: Actions are strictly bound to one specific managed server ID.
5. **Target CIDR Validation**: The server IP address must match the server's configured allowed CIDRs before dialing SSH.
6. **SSH Host-Key Pinning**: Host fingerprints must match the pinned fingerprint in SQLite. Unknown or changed keys abort execution.
7. **DNS/Target Safety Controls**: Destination IP is resolved and verified against CIDR policy prior to opening TCP connections.
8. **Payload-Bound Approvals**: Approvals are cryptographically bound to an immutable payload SHA-256 digest.
9. **Separation of Duties**: The user proposing an action cannot approve their own action (`requester_principal_id != approver_principal_id`).
10. **Pre-Execution Audit Persistence**: The start-audit record must be written synchronously to SQLite before SSH execution begins.
11. **Fail-Closed Audit Behavior**: If pre-execution audit write fails, execution MUST abort immediately.
12. **Credential Encryption at Rest**: Passwords and private keys remain encrypted via AES-256-GCM in SQLite.
13. **Secret Redaction**: Structured logger redacts secrets, credentials, Bearer tokens, and key material.
14. **Bounded Execution**: Execution stdout/stderr is capped at 64 KiB per stream and encrypted at rest.
15. **Timeout Handling**: Every remote operation is subject to strict context deadlines.
16. **Cancellation Handling**: Execution respects context cancellation and releases locks immediately.
17. **Per-Server Mutation Serialization**: Only one mutating operation can execute on a target server at any time.
18. **Durable Job Behavior**: Action execution state machine survives application restarts gracefully.
19. **Execution Result Auditing**: Every final outcome (`success`, `failed`, `cancelled`, `timed_out`) writes an append-only audit event.
20. **MCP Server-Side Authorization**: MCP tools re-evaluate RBAC and server permissions on every call.
21. **HTTP Server-Side Authorization**: REST handlers re-evaluate permissions; hidden UI controls are not trusted.
22. **Reasoning Isolation**: AI reasoning outputs are advisory text and cannot directly call the executor.
23. **AI Cannot Bypass Safeguards**: AI recommendations must pass through policy validation, human approval, and audit logging.
24. **No Log Secret Exposure**: Command outputs and credentials are excluded from normal log streams.

---

## 10. Threat Model

- **Malicious AI Output**: AI model generates harmful shell commands. *Mitigation*: Actions use strictly typed parameters (`restart_service`), executable allowlists, and policy validation. Free-form commands are rejected.
- **Replay Attacks**: Attacker attempts to re-execute a previously approved action payload. *Mitigation*: Action approvals specify `one_time` execution, bounded expiration, and unique execution nonce tracking.
- **Unauthorized Elevation**: Operator attempts to approve their own request. *Mitigation*: Cryptographic payload digest matching and strict principal comparison (`requester_id != approver_id`).
- **Partial Execution Partition**: SSH connection drops mid-execution. *Mitigation*: State transitions to `outcome_unknown`, per-server lock is released, and automatic retries are forbidden.

---

## 11. Trust Boundaries

```text
Untrusted Input (User / AI / Trigger)
     |
     v
[Identity & RBAC Boundary] -> Validates Authenticated Principal & Permissions
     |
     v
[Policy & Approval Boundary] -> Validates Scope, Risk, Allowlist, Digest & Approvals
     |
     v
[Audit Persistence Boundary] -> Writes Synchronous Pre-Execution Audit Event
     |
     v
[Network & SSH Boundary] -> Validates CIDR, Host Fingerprint & Opens AES-Encrypted SSH
     |
     v
[Target Linux Server] -> Executes Constrained Command
```

---

## 12. Authorization Model

Authorization uses a multi-tier structure:
- **Policy Validation**: Evaluates target server environment, action risk tier, allowed parameter patterns, and blast-radius limits.
- **Authorization Decision**: Determines if human approval, multi-person approval, or policy-autonomous execution applies.
- **Deep-Copied Approval**: Constructs an immutable `domain.AuthorizedAction` containing frozen copies of policy, parameters, target ID, and approval signature.

---

## 13. Permission / RBAC Implications

Phase 7 introduces four new granular RBAC permissions:

- `actions.request`: Ability to propose an action request.
- `actions.approve`: Ability to authorize/approve a pending action request (restricted from approving own requests).
- `actions.execute`: Ability to trigger execution of an authorized action.
- `actions.read`: Ability to view action requests, approval state, execution results, and verification reports.

Default Role Mapping:
- `administrator`: `actions.request`, `actions.approve`, `actions.execute`, `actions.read`
- `operator`: `actions.request`, `actions.execute`, `actions.read`
- `viewer`: `actions.read`
- `auditor`: `actions.read`

---

## 14. Approval Model

- **Low-Risk / Autonomous Policy**: Small diagnostic or service health check actions may execute automatically ONLY if an explicit `policy_autonomous` rule exists AND server `autonomous_remediation_enabled = 1` AND target environment is `non-production`.
- **Medium / High-Risk Policy**: Requires explicit human authorization (`human_approval`).
- **Critical / Break-Glass Policy**: Requires multi-person authorization (`multi_person_approval`) where two separate authorized users sign the payload digest.

---

## 15. Separation-of-Duties Requirements

For any action requiring human approval:
- The system checks `requester_principal_id != approver_principal_id`.
- If an operator proposes an action request, their account is blocked from approving that specific request ID.
- Multi-person approvals require two distinct approver account IDs, both different from the requester.

---

## 16. Payload-Binding Requirements

Approvals sign a SHA-256 digest computed over the canonical JSON representation of:
- `server_id`
- `action_type`
- `target_resource`
- `parameters_json`
- `preconditions_digest`
- `expires_at`

If any field is altered prior to execution, digest verification fails and execution aborts.

---

## 17. Precondition Model

Immediately before opening SSH, the `PreconditionChecker` re-reads authoritative target state:
1. Target server is enabled and not in maintenance lock.
2. Target service or resource exists in current Server Facts / Inventory.
3. Relevant monitoring alert or trigger condition remains active.
4. Approval timestamp has not expired.

If any precondition check fails, state transitions to `precondition_failed` and execution is canceled.

---

## 18. Execution Lifecycle & State Machine

```text
[Submitted]
   │
   ▼
[Policy Validated] ──► (Denied) ──► [Rejected]
   │
   ▼
[Pending Approval] ──► (Expired) ──► [Expired]
   │
   ▼
[Authorized]
   │
   ▼
[Checking Preconditions] ──► (Failed) ──► [Precondition Failed]
   │
   ▼
[Pre-Audit Persisted] ──► (Audit Write Failed) ──► [Failed Closed]
   │
   ▼
[Executing SSH] ──► (Timeout / Cancel / SSH Error) ──► [Execution Failed / Outcome Unknown]
   │
   ▼
[Verifying Postcondition]
   │
   ├─► (Resolved / Improved) ──► [Completed Success]
   └─► (Unchanged / Worse) ──► [Verification Failed] ──► [Triggering Rollback]
                                                               │
                                                               ├─► [Rollback Succeeded]
                                                               └─► [Rollback Failed]
```

---

## 19. Execution Idempotency

- Every `ActionRequest` generates a unique UUID `request_id`.
- Action specifications must explicitly define idempotency properties (`restart_service` is idempotent).
- Non-idempotent actions enforce single-use replay protection.

---

## 20. Duplicate-Execution Prevention

- SQLite table `action_executions` enforces a unique constraint on `(server_id, payload_digest, execution_nonce)`.
- If a client attempts to submit or execute a duplicate payload while an execution is pending or running, the repository returns `ErrConflict`.

---

## 21. Per-Server Serialization

- Reuses `internal/jobs` per-server lock infrastructure.
- Only one mutating operation (job or action) can hold the server lock simultaneously.
- Concurrent requests for the same server queue or fail fast based on caller preference.

---

## 22. Implementation Defaults (Timeouts & Concurrency)

The following parameters are classified as **IMPLEMENTATION DEFAULTS**:

- **Overall Pipeline Context Deadline**: 120 seconds.
- **SSH Execution Context Deadline**: 60 seconds.
- **Precondition Check Context Deadline**: 10 seconds.
- **Post-Action Verification Context Deadline**: 30 seconds.
- **Global Concurrent Action Executions**: 4 concurrent SSH action executions across all servers.
- **Per-Server Concurrent Mutating Operations**: Strictly 1.

---

## 23. Cancellation Semantics

- Operators with `actions.execute` permission can send a cancellation request via API/MCP.
- Context cancellation terminates the SSH process immediately.
- Result state is marked `cancelled`.

---

## 24. Retry Semantics

- **Mutating Actions**: Automatic retries are strictly **forbidden**. A failed or timed-out mutation transitions to `failed` or `outcome_unknown`.
- **Read-Only Verification**: Up to 2 retries with exponential backoff are allowed for post-execution verification reads.

---

## 25. Crash / Restart Recovery

- Upon server startup, `ActionScheduler.RecoverPendingActions()` scans `action_executions` table for rows in state `executing` or `verifying`.
- Because remote outcome cannot be guaranteed after a process crash, interrupted executions transition to `outcome_unknown` and write an audit event. They are never re-executed automatically.

---

## 26. Failure Semantics

- Failures are classified into explicit error codes: `policy_denied`, `approval_expired`, `precondition_failed`, `audit_persistence_failed`, `ssh_connect_failed`, `execution_failed`, `verification_failed`, `rollback_failed`.
- Every failure path releases the server serialization lock.

---

## 27. Fail-Closed Requirements

- If policy matching produces an error or ambiguous result -> DENY.
- If approval signature or digest check fails -> DENY.
- If pre-execution audit logging fails to persist -> CANCEL EXECUTION.
- If host key verification fails -> ABORT SSH.

---

## 28. Verification / Postcondition Model

- `Verifier` executes immediately after command completion.
- Re-queries authoritative collectors (e.g., `systemctl is-active`, HTTP health probe, journal log error rate).
- Classifies outcome into domain enum: `Resolved`, `Improved`, `Unchanged`, `Worse`, `VerificationFailed`.

---

## 29. Rollback Model

- If verification yields `Unchanged`, `Worse`, or `VerificationFailed`, and the policy registered a static rollback command, `RollbackExecutor` runs.
- Rollback execution follows the exact same safety pipeline (pre-audit, SSH execution, audit logging).

---

## 30. Rollback Failure Behavior

- If rollback fails or is marked `unavailable`, state transitions to `rollback_failed`.
- Triggers high-priority security alert and operator notification.
- Autonomous remediation on that server is automatically disabled until manual operator intervention.

---

## 31. Audit Model

Appends immutable audit entries to `audit_logs` and `action_audits`:
- `event_type`: `action.request`, `action.approve`, `action.start`, `action.complete`, `action.verify`, `action.rollback`.
- Stores canonical JSON payload digests, requester/approver IDs, execution duration, command exit codes, and sanitized evidence references.

---

## 32. Secret-Handling Requirements

- No plaintext passwords, private keys, authorization headers, or tokens are logged or returned in API responses.
- Output streams pass through `internal/logsafe` redacting filter before being saved to encrypted stdout/stderr columns.

---

## 33. Credential Handling

- SSH credentials are fetched from `internal/vault` at execution time and held in memory only for the duration of the SSH session.
- Private key byte arrays are zeroized (`clearBytes`) immediately after connection teardown.

---

## 34. SSH Execution Integration

- Integrates with `internal/sshx`.
- Employs `sshx.Runner.RunCommand()` using structured executable + argument vectors (e.g., `["/bin/systemctl", "restart", "nginx"]`).
- Shell expansion, piping, and semicolon chaining are disabled unless break-glass shell (`server_exec`) policy approval is granted.

---

## 35. Scheduler / Jobs Integration

- Reuses scheduler lease pattern from `internal/jobs`.
- Actions are scheduled as high-priority, single-execution jobs in the SQLite job queue.

---

## 36. Store / Persistence Requirements

Migration `0013_controlled_actions.sql` will add four new SQLite tables and update `servers`:
1. `ALTER TABLE servers ADD COLUMN autonomous_remediation_enabled INTEGER NOT NULL DEFAULT 0 CHECK(autonomous_remediation_enabled IN (0,1));`
2. `action_policies`: Policy definitions, risk tiers, allowlists, CIDR rules, and approval requirements.
3. `action_requests`: Action proposal details, parameters, target server, requester, status.
4. `action_approvals`: Approval signatures, approver IDs, payload digests, expiration timestamps.
5. `action_executions`: Execution lifecycle state, nonces, start/end timestamps, stdout/stderr ciphertext, verification results, rollback state.

---

## 37. Schema / Migration Implications

- Migration `0013_controlled_actions.sql` will be strictly additive.
- Additive foreign keys reference `servers(id)`, `users(id)`, and `audit_logs(id)`.
- Indexes created on `(server_id, status)`, `(payload_digest)`, and `(created_at)`.

---

## 38. HTTP / API Implications

New REST API endpoints under `/api/actions`:
- `POST /api/servers/{id}/actions/request` (`actions.request`)
- `GET /api/servers/{id}/actions` (`actions.read`)
- `GET /api/actions/{id}` (`actions.read`)
- `POST /api/actions/{id}/approve` (`actions.approve`)
- `POST /api/actions/{id}/execute` (`actions.execute`)
- `POST /api/actions/{id}/cancel` (`actions.execute`)

---

## 39. MCP Implications

New MCP tools exposed to AI clients:
- `action_request_propose`: Proposes a typed action request (returns request ID and pending status).
- `action_status_get`: Checks status, verification result, and audit state of an action.
- `action_list`: Lists actions for a target server.
- *Note*: AI tools CANNOT call `action_approve` or `action_execute`. Approval and execution tools are restricted from automated AI clients.

---

## 40. Web UI Implications

- New **Actions & Remediation** tab in server details modal.
- Exposes Pending Approvals queue, Action Execution History, Verification Status, Autonomous Opt-In Toggle, and Approval Modal for operators.
- Separation-of-duties enforcement: "Approve" button disabled for operator's own requests.

---

## 41. Reasoning Integration Boundaries

- AI Reasoning Engine ([internal/reasoningapp](file:///c:/Users/M.Zeynali/Documents/InfraForge-Antigravity/internal/reasoningapp)) can include an `ActionRequest` recommendation in its advisory output.
- The output recommendation is parsed into an untrusted proposal and posted to `POST /api/servers/{id}/actions/request`.
- The reasoning engine has **NO direct reference** to `actions.Executor` or `sshx.Runner`.

---

## 42. Explicit Prohibition Against AI Safeguard Bypassing

> **SECURITY MANDATE**
> Under no circumstances shall an AI model output, MCP tool invocation, or reasoning workflow bypass authentication, authorization, policy checks, human approvals, pre-execution audit logging, CIDR checks, or SSH host-key verification. AI outputs are advisory hypotheses only.

---

## 43. Backward Compatibility

- Schema Migration 13 is fully additive and backwards-compatible with Schema 12.
- Existing servers, metrics, facts, logs, and alerts remain unaffected.
- Disabling Phase 7 policies keeps system in Phase 6 continuous knowledge mode.

---

## 44. Upgrade / Migration Considerations

- Requires automatic pre-migration backup before applying Migration 13.
- Key rotation support (`infraforge key rotate`) must re-encrypt encrypted stdout/stderr columns in `action_executions`.

---

## 45. Test Strategy

Phase 7 implementation requires a 100% pass rate across a comprehensive test matrix spanning unit, integration, negative security, and concurrency tests.

---

## 46. Unit-Test Matrix

- Policy matching logic (allow, deny, human_approval, autonomous).
- Separation of duties logic (`requester == approver` rejection).
- Payload SHA-256 digest generation and verification.
- Action request parameter validation and allowlist filtering for `restart_service`.
- Replay nonce check and duplicate suppression.

---

## 47. Integration-Test Matrix

- Full execution lifecycle test against mock SSH server.
- Post-action verification success path.
- Post-action verification failure triggering automatic rollback.
- SQLite migration 0013 upgrade and rollback recovery drill.

---

## 48. Security Negative-Test Matrix

- Attempt action execution with invalid approval signature -> REJECT.
- Attempt action execution with expired approval -> REJECT.
- Attempt action approval by requester -> REJECT.
- Attempt action execution with host key mismatch -> ABORT.
- Attempt action execution with target IP outside allowed CIDRs -> ABORT.
- Force audit log insert failure before SSH -> ABORT EXECUTION.
- Inject shell metacharacters in typed parameters -> REJECT.

---

## 49. Failure-Path Test Matrix

- SSH connection timeout during action execution -> Transition to `timed_out`.
- Remote server unexpected reboot during command execution -> Transition to `outcome_unknown`.
- Verification command failure -> Transition to `verification_failed`.
- Rollback execution failure -> Transition to `rollback_failed` & alert.

---

## 50. Concurrency & Recovery Tests

- Concurrent action execution requests on same server -> 1 executes, 1 serializes/fails.
- Application crash during `executing` state -> Process restart recovers state to `outcome_unknown` without re-running SSH.

---

## 51. Acceptance Criteria

1. Schema Migration `0013_controlled_actions.sql` applies cleanly and passes integrity checks.
2. `internal/actions` contracts are fully implemented and unit tested.
3. Every SSH action execution writes a pre-audit log entry prior to dialing SSH.
4. If pre-audit write fails, execution fails closed.
5. Multi-person approval and separation-of-duties are strictly enforced.
6. Initial execution surface is restricted to `restart_service` with human approval.
7. Autonomous remediation is disabled by default and enforces per-server opt-in.
8. AI reasoning recommendations cannot execute directly without passing through policy and approval gates.
9. `go test -count=1 ./...` and `go vet ./...` pass with 0 errors.

---

## 52. Definition of Done

- All 51 acceptance criteria met.
- All new code formatted with `gofmt`.
- All security negative tests pass.
- Documentation updated across `README.md`, `SECURITY.md`, and `docs/`.

---

## 53. Resolution of Spec Ambiguities

All material design decisions have been resolved:
- **Autonomous Remediation**: Disabled by default. Opt-in per target server required in database.
- **Rollback Specification**: Trusted, typed, predefined, server-side controlled in policy. Dynamic untrusted rollbacks prohibited.
- **Initial Executable Surface**: `restart_service` ONLY, requiring human approval.
- **Zero Open Questions**: No TBDs or unresolved design decisions remain in this specification.

---

## 54. Recommended Implementation Sequence

Phase 7 implementation is divided into 5 reviewable, dependency-aware stages:

### Stage 1: Domain Models & Database Persistence
- Implement Migration `0013_controlled_actions.sql`.
- Add domain types, errors, and SQLite store methods for action requests, policies, approvals, executions, and server opt-in.
- Unit test store persistence and migration upgrade.

### Stage 2: Policy Engine & Approval Pipeline
- Implement `actions.PolicyValidator` and `actions.Authorizer`.
- Implement payload digest calculation, separation-of-duties check, and RBAC permission checks.
- Add security negative unit tests.

### Stage 3: SSH Executor & Pre-Audit Pipeline
- Implement `actions.Executor` for `restart_service` using `sshx.Runner` and `actions.PreconditionChecker`.
- Wire synchronous pre-execution audit logging into `actions.AuditRecorder`.
- Add mock SSH integration tests verifying fail-closed behavior on audit error.

### Stage 4: Verifier, Rollback & State Machine
- Implement `actions.Verifier` and rollback execution pipeline.
- Implement background action scheduler leases, recovery on startup, and cancellation handlers.
- Add lifecycle integration tests.

### Stage 5: REST API, MCP Server & Web UI Surfaces
- Add REST API endpoints under `/api/actions`.
- Add MCP tools `action_request_propose`, `action_status_get`, `action_list`.
- Add Web UI Actions tab and server opt-in toggle to server details modal.
- Perform end-to-end acceptance testing.
