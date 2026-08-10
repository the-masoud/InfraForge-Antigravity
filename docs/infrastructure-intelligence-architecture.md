# Infrastructure Intelligence and Controlled Action Architecture

## Purpose

InfraForge is an AI Infrastructure Operations Platform, not only a monitoring system. Monitoring is one authoritative input into a wider intelligence architecture that can eventually discover infrastructure, understand current behavior, correlate logs and incidents, explain probable causes, recommend safe responses, and execute only explicitly authorized actions.

Phase 3A.3 defines contracts and boundaries only. Nothing in this design is connected to application startup or production traffic.

## Layer model

```text
Discovery Layer --------------------+
Monitoring and Observability -------+
Log Intelligence ------------------+|
                                     vv
                         Infrastructure Knowledge
                                     |
                                     v
                            Approved Context
                                     |
                                     v
                              AI Reasoning
                                     |
                          untrusted ActionRequest
                                     |
                                     v
Policy Validation -> Authorization -> AuthorizedAction
                                     |
                                     v
                         Controlled Action Executor
                                     |
                                     v
                         Target Infrastructure
                                     |
                                     v
                      Execution Result (operation only)
                                     |
                                     v
                    Independent Post-Action Verification
                                     |
                                     v
              Resolved / Improved / Unchanged / Worse / Failed
                                     |
                                     v
                       Close / Investigate / Roll Back / Escalate
                                     |
                                     v
                         Append-Oriented Action Audit
```

No layer may bypass the next security boundary. In particular, AI reasoning cannot call an executor, and discovery cannot write directly to storage.

## Discovery Layer — what exists

Discovery identifies operating systems, hardware, installed packages, services, containers, and network configuration. It is independent from telemetry and monitoring.

The discovery subsystem consists of replaceable, source-independent `Provider` and `Normalizer` contracts. Future providers may use Linux SSH, a local agent, a cloud API, a container platform, or a virtualization platform. Providers return bounded source observations. Normalizers validate and translate these observations into typed fact candidates. The discovery layer as a whole produces normalized infrastructure knowledge.

Providers and normalizers must be read-only, least-privilege, server-scoped, cancellable, bounded, and auditable. They cannot persist facts, expose credentials, make AI interpretations, perform remediation, or bypass authorization. The existing `ServerFact` repository remains the authoritative current-knowledge persistence boundary.

## Monitoring and Observability Layer — what is happening

Existing metrics, health checks, monitoring history, and alerts describe current and historical operational behavior. Those systems remain authoritative and are not converted into `ServerFact` records.

Monitoring may inform infrastructure context and reasoning, but it does not own discovered inventory, relationships, incident explanations, or actions. Phase 3A.3 changes no collector, metric, alert, scheduler, or monitoring behavior.

## Log Intelligence Layer — what operational evidence says

The future Log Intelligence Layer will understand approved system and application logs, errors, failure patterns, and operational context. Its contract accepts a bounded server/resource-scoped time range and produces sanitized evidence summaries, failure classifications, correlation identifiers, timestamps, and references to an authoritative log source. Explicit source-failure results prevent collection or query failure from being interpreted as "no errors."

It must not expose raw secrets, authentication material, HTTP identity metadata, credentials, or unbounded log payloads. Collection, storage, transport, and parsing implementations are deferred. This phase adds no log collector or log persistence.

## Infrastructure Knowledge Layer — approved context

Phase 5 implements this layer as a bounded ephemeral assembler over existing
authoritative stores. Persistent logs and incidents remain explicit unavailable
sections rather than fabricated empty evidence.

The knowledge layer assembles an ephemeral read model from existing authoritative sources:

- server inventory for identity;
- `ServerFact` storage for current infrastructure knowledge;
- monitoring and metrics storage for operational state;
- alert storage for active and historical alert evidence;
- approved log evidence from log intelligence;
- authoritative incident history when available;
- future relationship providers or authoritative relationship systems.

It does not duplicate these sources, expose SQL, or store credentials. `InfrastructureContext` exists only for the bounded read operation. `ApprovedContextReader` is the future consumer boundary; authorization and visibility filtering must happen before and during assembly.

Future relationship concepts include:

- server `runs_service` service;
- server `contains_package` package;
- server `hosts_container` container;
- server `belongs_to_environment` environment;
- server `connects_to_resource` network or infrastructure resource.
- service `depends_on` database or service;
- container `hosted_on` server;
- service `listens_on` endpoint;
- application `depends_on` service.

These are vocabulary only. Phase 3A.3 adds no graph database, relationship table, relationship persistence, or inference engine.

## AI Reasoning Layer — analysis, not authority

Phase 5 implements this layer through a provider-neutral analyzer, a hardened
OpenAI-compatible HTTPS adapter, validated evidence references, safe run
persistence, and authorized API/MCP/UI workflows. It does not implement action
authorization or execution.

The future reasoning layer receives only approved `InfrastructureContext`. It may correlate facts, monitoring signals, alerts, sanitized log evidence, incidents, and relationships to produce:

- probable causes with bounded evidence references;
- a distinct problem statement and explicit uncertainty/evidence gaps;
- an incident explanation;
- confidence estimates;
- recommended solutions;
- an optional untrusted `ActionRequest` proposal.

The reasoning layer cannot access credentials, SSH keys, passwords, SQL internals, raw commands, collectors, or executor implementations. A probable cause remains a hypothesis, confidence is not authority, and its proposal cannot be executed directly. Low-confidence results may recommend collecting additional diagnostics without proposing an action.

## Action Decision Layer — policy and authorization

`ActionRequest` describes intent without executable material: target resource and environment, an allowlisted action type, bounded typed parameters, reason, supporting evidence, confidence, risk, requested scope, preconditions, expected result, and request time. Normal actions are represented as typed intent such as `restart_service` with a service resource, never as an unrestricted shell string.

`ActionPolicy` is fail-closed and distinguishes denial, human approval, policy-autonomous operation, and separately restricted emergency-autonomous operation. It restricts action types, server/environment/resource scope, typed parameters, risk, blast radius, concurrency, frequency, time windows, timeout, rollback requirements, bounded post-action verification, and safety conditions. Autonomous modes require explicit target/resource restrictions and conditions; emergency mode is one-target, one-at-a-time, and one-use. AI confidence never selects a mode or supplies authorization.

`AuthorizationDecision` records the authority, mode, bounded validity, replay policy, exact request digest, and exact policy digest. Only the validated constructor can form `AuthorizedAction`; it deep-copies request and policy slices into private fields. Changing a target, parameter, scope, precondition, evidence item, policy, or action type invalidates the binding. A unique action identity and one-time/repeatable replay classification give a future persistence layer an explicit replay key. One-time consumption storage remains deferred.

## Controlled Action Execution Layer — future approved execution

The future `Executor` accepts only `AuthorizedAction`, never `ActionRequest`, reasoning output, AI text, or credential material. A separate precondition checker must re-read authoritative state immediately before execution. The executor will execute only the bound intent and enforce target scope, permission limits, policy concurrency, deadlines, bounded result collection, cancellation, and rollback constraints. It cannot make policy decisions or expand scope.

Possible future action types include restarting a failed service or unhealthy container, rotating logs, cleaning explicitly safe temporary files, applying approved configuration, collecting additional diagnostics, and disabling a component when policy allows. None is implemented in this phase.

`ActionResult` answers only whether execution succeeded, failed, timed out, or was cancelled. It records bounded execution evidence and whether rollback is unavailable, available, succeeded, or failed; rollback is never promised universally.

Independent `ActionVerification` must recollect authoritative health, metrics, alerts, service state, or sanitized log evidence and classify the problem as resolved, improved, unchanged, worse, or verification-failed. Successful execution does not prove incident resolution. Verification drives close, continued investigation, separately approved rollback, or escalation.

`ActionAudit` is an append-oriented event contract linking incident/context, reasoning, evidence, request digest, policy, authorization, execution, verification, rollback, escalation, and final incident outcome. It stores bounded sanitized summaries and authoritative references rather than credentials or uncontrolled raw output.

## Dependency direction

```text
domain contracts and validation
        ^
        |
discovery / monitoring / log intelligence
        |
        v
authoritative stores -> knowledge assembly -> approved context
                                           |
                                           v
                                      reasoning
                                           |
                                           v
                          policy -> authorization -> actions
```

- Domain owns vocabulary, validation, bounds, and business invariants.
- Discovery owns future collection contracts, never persistence.
- Monitoring owns telemetry, health, and alerts.
- Log intelligence owns future sanitized log-analysis contracts.
- Store owns persistence only.
- Knowledge owns ephemeral approved context assembly.
- Reasoning owns analysis contracts and proposals only.
- Actions own policy-controlled execution contracts, not implementations.
- MCP/API/UI may eventually expose approved context and workflows but cannot bypass these layers.

## Security boundaries

Future implementations must enforce all of the following:

- least-privilege, server-scoped identities;
- credential isolation from facts, context, reasoning, action requests, results, and audits;
- no AI access to private keys, passwords, tokens, unrestricted shell, raw commands, or database internals;
- explicit authorization and policy validation for every action;
- immutable binding between approved intent, evidence, target, and execution;
- bounded targets, payloads, output, timeouts, retries, and concurrency;
- audit trails for requester, evidence, policy, authorization, execution, rollback, and outcome;
- visibility filtering before context reaches any consumer;
- rollback strategy where practical and explicit acknowledgement where rollback is impossible;
- fail-closed behavior when policy, authorization, or audit persistence fails.

## Explicitly deferred

This phase adds no SSH execution, remote command, discovery collector, agent, scheduler, worker, background job, remediation executor, AI model client, MCP tool, API endpoint, UI, runtime wiring, database table, or schema migration.

## Phase ownership after Phase 5

Phase 6, **Continuous Infrastructure Knowledge**, owns persistent sanitized log
intelligence, observed/inferred relationship persistence and reconciliation,
opt-in recurring discovery, continuous knowledge refresh, and bounded inclusion
of those sources in approved reasoning context. Phase 7 owns controlled action
authorization/runtime execution and remediation. A model proposal remains
non-executable throughout Phase 6.
