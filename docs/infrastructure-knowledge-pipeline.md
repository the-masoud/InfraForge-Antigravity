# Infrastructure Knowledge Pipeline

## Purpose

InfraForge keeps these questions separate:

| Layer | Question | Examples |
| --- | --- | --- |
| Monitoring | What is happening now? | CPU use, memory use, health, telemetry, alerts |
| Discovery | What exists? | OS, packages, services, networks, containers, hardware |
| Knowledge | What do we understand? | Current facts, provenance, freshness, relationships, relevant operational state |
| Approved AI context | What may this operator or client safely consume? | A visibility-scoped, credential-free context view |
| Reasoning | Why is it happening and what may help? | Probable causes, confidence, explanations, recommendations |
| Controlled action | What approved change may be made? | Policy-scoped, authorized, audited action intent |
| Verification | Did the action improve the original problem? | Fresh health, metric, alert, service, and log evidence |

Monitoring records never become facts. Discovery observations are not telemetry. Knowledge context is an ephemeral read model, not another persistence system.

## Conceptual pipeline

```text
Discovery Provider
        |
        v
Bounded RawDiscoveryResult
        |
        v
Normalizer
        |
        v
Validated DiscoveryResult / DiscoveredFact
        |
        v
ServerFact Repository (authoritative current knowledge)
        |
        v
Infrastructure Context Assembler (Phase 5, read-only)
        |
        v
ApprovedContextReader
        |
        v
Authorized AI / MCP / API Consumer
```

The expanded reasoning and controlled-action boundaries are specified in
`docs/infrastructure-intelligence-architecture.md`. Reasoning may propose an
untrusted action request, but only policy validation and independent
authorization can produce the `AuthorizedAction` accepted by a future executor.
Execution success and incident resolution remain separate: fresh authoritative
verification determines whether the problem resolved, improved, stayed
unchanged, became worse, or could not be verified before closure, rollback, or
escalation.

Phase 3A.3 originally defined contracts and boundaries only. Phase 5 now wires
the bounded context assembler and provider-neutral reasoning workflow; action
authorization and execution remain unwired.

## Discovery and normalization boundary

### Discovery provider

A provider:

- Uses one declared `DiscoverySource`.
- Supports an explicit set of `DiscoveryCapability` values.
- Collects only the requested, server-scoped information.
- Returns bounded, ephemeral `RawDiscoveryObservation` values.
- Does not write facts, query unrelated servers, interpret knowledge for AI, or perform remediation.

Raw observations carry a capability, format identifier, and bounded payload. They are internal normalization input. They are not persisted, exposed to AI, or treated as facts.

### Normalizer

A source-aware normalizer:

- Validates raw result ownership, source, collection time, formats, and bounds.
- Parses source-specific observations.
- Produces typed `DiscoveredFact` candidates in a `DiscoveryResult`.
- Applies the existing `ServerFact` value validation rules.
- Performs no collection, persistence, AI interpretation, or remediation.

### ServerFact repository

The repository:

- Remains the only current-fact persistence boundary.
- Rejects stale collection timestamps.
- Stores source and collection provenance already present in `ServerFact`.
- Does not receive credentials, raw provider payloads, commands, monitoring samples, or alert events.

No new persistence or duplicate copy is introduced.

## Infrastructure context read model

`InfrastructureContext` is an ephemeral view assembled from authoritative existing systems. Depending on an approved request, it may reference:

- Minimal server identity.
- Current server facts.
- A current monitoring-state summary.
- Relevant alert summaries.
- Future inferred or discovered infrastructure relationships.

It is not stored. It contains no SQL rows, database handles, credentials, private keys, raw commands, raw discovery output, or collector implementation details.

`ApprovedContextReader` is the Phase 5 boundary for AI, MCP, and API consumers.
Authorization and visibility policy must be resolved before and during assembly.
Consumers never receive direct repository or database access.

## Infrastructure relationships

Relationship contracts describe future context concepts only:

- Server `runs_service` service.
- Server `contains_package` package.
- Server `belongs_to_environment` environment.
- Server `connects_to_resource` resource.

Relationships have server ownership, a typed relationship, a target kind and identifier, provenance, and optional confidence. Phase 3A.3 adds no graph database, relationship table, inference engine, or relationship persistence.

## Knowledge freshness and confidence

Knowledge consumers must distinguish:

- `CollectedAt`: when the authoritative source observation was collected.
- `Source`: which discovery source produced the knowledge.
- `Freshness`: a read-time assessment of current, stale, or unknown.
- `Confidence`: an optional read-time score from 0 through 1 with an explainable future policy.
- `Scope`: whether knowledge is current or historical.

Current `ServerFact` storage remains current-state only. Freshness and confidence are context annotations and are not written back into facts. Historical scope may be supported by existing or future authoritative history systems, but this phase adds no history storage and must not label current facts as historical evidence.

Freshness must be assessed against an explicit context `AsOf` time and a policy appropriate to the source and capability. It must not be inferred from database insertion order.

## Layer responsibilities

### Domain

- Owns discovery and knowledge vocabulary, value types, validation, timestamps, and bounds.
- Depends on neither storage nor provider implementations.

### Discovery

- Collects source-specific information through replaceable providers.
- Has no persistence or AI-consumer responsibilities.

### Normalization

- Converts bounded raw observations into validated fact candidates.
- Has no collection, persistence, or interpretation responsibilities.

### Store

- Persists authoritative current facts only.
- Does not execute discovery or assemble AI context.

### Knowledge layer

- Reads approved data from authoritative systems.
- Assesses freshness and visibility at read time.
- Produces an ephemeral `InfrastructureContext`.
- Does not mutate infrastructure or duplicate storage.

### MCP and API

- May expose only the approved context interface in a future phase.
- Must repeat authorization and output filtering.
- Never bypasses the knowledge layer to expose credentials, raw collectors, or SQL internals.

No layer may bypass the normalization, persistence, authorization, or approved-context boundaries assigned to it.

## Security boundaries

Future implementations must enforce:

- Least-privilege and read-only source access.
- Server-scoped authorization for collection, persistence, and context reads.
- Credential isolation from requests, observations, facts, context, errors, and audit summaries.
- Bounded payloads, explicit deadlines, and cancellation.
- Auditing of requester, server, source, capabilities, policy decision, and outcome.
- Visibility filtering before context reaches any consumer.
- No unrestricted-command assumption.
- No direct AI access to credentials, private keys, raw commands, provider implementations, or database internals.
- No remediation or automated action through discovery or knowledge interfaces.

## Explicitly deferred

This design adds no SSH execution, remote command execution, provider implementation, collector, agent, scheduler, worker, background job, MCP tool, API endpoint, UI, remediation, automated action, runtime wiring, database table, or schema migration.
