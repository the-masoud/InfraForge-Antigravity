# Phase 5 bounded infrastructure reasoning

## Repository ownership and scope

Phase 5 implements the contract-only `Infrastructure Knowledge Layer — approved
context` and `AI Reasoning Layer — analysis, not authority` from
`docs/infrastructure-intelligence-architecture.md`. README section 30 had left
vendor/model integration and inferred relationships for a later phase; the
existing knowledge and reasoning contracts were the most specific partially
implemented documented capability, so Phase 5 closes that vertical slice.

The `Action Decision Layer — policy and authorization` and `Controlled Action
Execution Layer — future approved execution` remain deferred. Phase 5 can
validate an untrusted typed proposal but cannot authorize or execute it.
Persistent log intelligence, incident persistence, graph/relationship
persistence, and recurring discovery also remain deferred by README section 30
and their respective architecture headings.

## Actual product flow

```text
authorized HTTP or MCP request
  -> server scope and reasoning permission
  -> mandatory start audit
  -> ephemeral knowledge assembler
  -> bounded authoritative evidence and explicit source states
  -> provider-neutral Analyzer
  -> HTTPS OpenAI-compatible adapter (when configured)
  -> strict structured-result and known-reference validation
  -> safe run/result/evidence persistence
  -> advisory UI/API/MCP response
```

There is no path from the analyzer to SSH, jobs, policies, approvals, or an
executor. A recommendation is not authorization and an action proposal is not
execution.

## Evidence and data minimization

One analysis is limited to one authorized server. Context contains at most 128
facts (1 KiB per included value), 128 current alert instances, 256 ephemeral inventory-derived
relationships, 50 deterministic findings, one latest metric sample, and one
latest monitoring observation. Service/package relationships are deterministic
views of authoritative current inventory and are not persisted as a graph.
Facts, metrics, and monitoring observations older than 24 hours at the context
`AsOf` time are labeled stale rather than silently represented as current.

Evidence references use known identifiers such as `fact:<id>`, `metric:<id>`,
`monitoring:<id>`, `alert:<id>`, and `finding:<id>`. Provider references are
validated against the exact assembled context. Unknown evidence, another
server, or an unknown proposed-action resource makes the entire provider result
invalid. No partial result is trusted.

Persistent log intelligence and incidents are not available yet. Their section
state is `unavailable`; InfraForge does not send live raw journal output as a
substitute. Infrastructure-provided strings are serialized inside an explicit
untrusted-data boundary and cannot alter the trusted provider instruction.

## Provider and credential security

Core orchestration depends only on `reasoning.Analyzer`. Production can select
`openai_compatible`; deterministic fake analyzers exist only in tests. An empty
provider configuration leaves monitoring, discovery, alerts, inventories, and
all deterministic intelligence usable while reasoning fails safely.

The API key is accepted only from `INFRAFORGE_REASONING_API_KEY`. The adapter:

- requires an HTTPS endpoint with a public DNS hostname;
- rejects credentials, query strings, and fragments in the endpoint;
- resolves and rejects private, loopback, link-local, multicast, and
  unspecified destinations;
- disables redirects;
- applies connection, TLS, response-header, overall-request, response-byte,
  output-token, and concurrency bounds;
- performs no automatic retry;
- emits only classified safe errors and never provider response bodies.

The database contains no prompt, API key, authorization header, raw provider
response, or chain-of-thought. Audit summaries contain only bounded workflow
status.

## Persistence and failure semantics

Migration `0011_reasoning_intelligence` is additive. `reasoning_runs` records
server ownership, requester identity, objective, provider name, context digest,
bounded structured result, classified safe failure, and timestamps.
`reasoning_run_evidence` preserves the accepted result's bounded provenance.
Completing a run and inserting its evidence share one SQLite transaction.

Failures distinguish provider-not-configured at the application boundary,
cancellation, timeout, generic provider/network failure, malformed/oversized
provider output, invalid structured output, and unknown evidence/resource
references. Deterministic subsystems are independent of provider health.

## Operator surfaces

- `POST /api/servers/{id}/reasoning` (`reasoning.run`)
- `GET /api/servers/{id}/reasoning?before=&limit=` (`reasoning.read`)
- `GET /api/servers/{id}/reasoning/{runID}` (`reasoning.read`)
- MCP `server_reason` (`reasoning.run`, server scoped)
- Embedded server-details **Reasoning** tab

The UI labels results as advisory inference and does not expose raw prompt or
provider payloads.
