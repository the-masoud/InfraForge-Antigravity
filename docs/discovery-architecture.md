# Infrastructure Discovery Architecture

## Purpose

Infrastructure discovery answers **“What exists on this infrastructure?”** It produces current knowledge such as operating-system identity, hardware inventory, installed software, service definitions, network configuration, containers, and platform capabilities.

Discovery is separate from monitoring, which answers **“What is happening?”** Metrics, health checks, telemetry, monitoring history, and alert events remain in their existing systems and must never be represented as server facts.

## Data flow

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
Normalized DiscoveryResult
        |
        v
Authorization, validation, and audit boundary (future orchestration)
        |
        v
ServerFact Repository
```

A provider returns bounded source observations. A separate normalizer converts them into validated fact candidates. Neither writes the database. A future orchestration layer will verify server authorization, validate the result, record audit events, and persist accepted facts through the existing server-fact repository.

## Contracts

### DiscoverySource

`DiscoverySource` identifies where knowledge originated. Initial identifiers include `linux_ssh`, `local_agent`, and `cloud_api`. Source identifiers are typed but syntactically extensible so future container and virtualization providers do not require an SSH-shaped contract.

### DiscoveryCapability

A capability identifies a bounded class of infrastructure knowledge:

- `system_information`
- `hardware_information`
- `installed_packages`
- `services`
- `network`
- `containers`

Providers declare their capabilities. A request contains an explicit, duplicate-free capability set; it never means “run arbitrary discovery.”

### DiscoveryRequest

A request contains only:

- Target server ID
- Requested source
- Requested capabilities
- Explicit request time

It deliberately contains no credentials, shell commands, transport configuration, scheduler state, or persistence handle.

### DiscoveryResult and DiscoveredFact

`RawDiscoveryResult` contains bounded, source-specific observations for the normalization boundary. It is ephemeral and must never be persisted or exposed to AI consumers.

`DiscoveryResult` identifies the server, source, collection time, and normalized facts. `DiscoveredFact` uses the same value-type rules as `ServerFact` but has no database identity, creation timestamp, monitoring fields, or history semantics.

The result source becomes the future `ServerFact.Source`. Collection time becomes `ServerFact.CollectedAt`. The repository remains authoritative for stale-write prevention and current-fact persistence.

### Provider

The `Provider` interface exposes its source and capabilities and accepts one context-aware `DiscoveryRequest`. Providers collect bounded observations only. The `Normalizer` interface validates and converts those observations into normalized fact candidates. Neither may persist facts, modify servers, emit telemetry, schedule itself, or perform remediation.

No provider implementation exists in Phase 3A.2.

Phase 3A.4A adds the first transport-independent Linux provider core for system
and basic hardware facts. Its closed typed operations, parsers, capability
outcomes, bounds, and deferred runtime boundary are documented in
`docs/linux-discovery-provider.md`. It does not add a transport or persistence
orchestration.

Phase 3A.4B separates scalar facts from multi-item current inventory and adds a
pure bounded snapshot reconciliation model. Complete snapshots alone establish
authoritative absence; incomplete observations cannot produce removal evidence.
See `docs/inventory-reconciliation.md`. No collector or persistence is added.

## Layer boundaries

### Domain

- Defines source, capability, request, result, and normalized-fact contracts.
- Validates identifiers, ownership fields, timestamps, capability sets, and fact shapes.
- Has no dependency on discovery implementations or storage.

### Discovery layer

- Hosts future replaceable providers.
- Collects bounded source-specific observations.
- Uses a separate normalizer contract to produce normalized results.
- Does not know database schema or repository transactions.

### Store layer

- Persists current `ServerFact` knowledge.
- Rejects stale collections.
- Does not execute discovery or understand transport details.

### Server Facts

- Represent current server-scoped infrastructure knowledge.
- Do not represent metrics, monitoring history, alerts, health events, or telemetry.

## Security boundaries for future implementations

Every future orchestration and provider implementation must enforce:

- Read-only collection operations.
- A least-privilege identity appropriate to the source.
- Credential resolution outside requests and normalized results.
- Credential isolation from facts, errors, audit summaries, and provider output.
- Server-scoped authorization before provider invocation and again before persistence.
- Explicit requested capabilities; no unrestricted-shell assumption.
- Per-operation deadlines, cancellation, and bounded output.
- Auditable request identity, source, server, capabilities, policy decision, and outcome.
- Source-specific allowlists for any future commands or API operations.
- No remediation or configuration mutation in discovery providers.

The contract does not create users, configure SSH, carry credentials, or authorize execution.

## Lifecycle and replaceability

Providers are selected by typed source and capability rather than embedded transport logic. A future provider may use SSH, a local agent, a cloud API, a container platform, or a virtualization API while producing the same normalized result contract.

Replacing a provider does not change `ServerFact` persistence. Multiple source implementations may support the same capability, but future orchestration must choose one explicit source per request and preserve its provenance.

## Explicitly deferred

Phase 3A.2 adds no SSH execution, remote commands, provider implementation, discovery agent, collector, scheduler, worker, background job, MCP tool, HTTP API, UI, remediation, AI reasoning, or runtime integration.
