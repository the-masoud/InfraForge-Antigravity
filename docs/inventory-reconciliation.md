# Current Inventory Snapshot and Reconciliation Core

## Purpose and boundary

Scalar server facts answer questions such as which operating system or CPU count exists. Multi-item inventories—packages, services, network resources, and containers—require snapshot semantics because absence from a newer complete observation may be meaningful.

Phase 3A.4B adds only a bounded domain model and pure reconciliation core. It adds no collector, command execution, SSH, local transport, persistence, schema, scheduler, API, MCP, UI, AI runtime, or remediation.

## Authoritative removal invariant

Removal may only be derived from a newer, complete, valid inventory snapshot with the same trusted `ServerID`, inventory scope, and producer boundary as a valid complete previous baseline. Completeness derives from the existing `DiscoveryStateAvailable`; callers cannot set a separate authority boolean.

Partial, denied, unavailable, failed, unsupported, malformed, stale, wrong-server, wrong-scope, wrong-producer, and equal-time conflicting input cannot return an authoritative result. `Removed` means semantically absent from newer complete knowledge. It is neither a remote delete instruction nor a database operation.

## Snapshot semantics

Inventory scopes reuse the existing capabilities `installed_packages`, `services`, `network`, and `containers`. System and hardware facts remain scalar facts.

A snapshot binds a trusted server ID, scope, producer, UTC collection time with nanosecond precision, existing capability state, and bounded normalized items. Items carry only a scope-specific canonical identity and a small sorted list of bounded approved non-secret attributes. They cannot carry server IDs, sources, commands, credentials, arbitrary maps, configuration bodies, or logs. Collectors remain responsible for scope-specific identity and approved metadata normalization.

All observations required for a complete scope must succeed before a collector may produce `available`. A complete empty snapshot authoritatively means zero inventory. An incomplete empty snapshot proves no absence.

Identical duplicate items are deterministically deduplicated. Conflicting duplicate identities invalidate the snapshot. Identity is preserved exactly after UTF-8, control-character, edge-whitespace, and size validation; the generic reconciler never changes case or strips punctuation or versions.

## Reconciliation

The pure reconciler validates and canonicalizes both inputs before comparing them:

- No previous baseline plus a complete snapshot establishes an initial baseline and reports every item as `Added`.
- No previous baseline plus a complete empty snapshot establishes an authoritative empty baseline with no changes.
- An incomplete first snapshot is rejected.
- A newer complete snapshot produces `Added`, `Updated`, `Unchanged`, and `Removed` classes.
- An older snapshot is stale and rejected.
- Equal-time semantically identical inventory is an idempotent replay.
- Equal-time different inventory is a conflict and rejected.
- A previous baseline must itself be complete and valid.
- Different servers, scopes, and producers are rejected. Producer handover requires a future explicit mechanism.

Items and attributes are copied, indexed by canonical identity, and returned in identity order. Semantic payload equality compares sorted attribute name/value pairs without maps, floating-point conversion, wall-clock reads, or input-order dependence. Complexity is bounded O(n log n).

## Bounds

- 4,096 items per snapshot
- 512 bytes per identity
- 32 attributes per item
- 64 bytes per attribute name
- 1,024 bytes per attribute value
- 8 KiB aggregate attribute payload per item
- 4 MiB aggregate snapshot content
- 8,192 reconciliation entries, the maximum union of two valid snapshots

Inputs are rejected, never truncated. Size arithmetic checks remaining capacity before addition.

## Future persistence boundary

The future flow is:

```text
Restricted Discovery Operations
    -> Capability-specific Collector
    -> Validated Inventory Snapshot
    -> Authoritative Inventory Reconciler
    -> Authoritative Reconciliation Result
    -> Transactional Persistence Orchestrator
    -> Current Infrastructure Knowledge
```

Collectors report what was observed. The reconciler determines semantic change. Future persistence must apply the entire authoritative result atomically so crashes cannot expose a partially replaced inventory.

If snapshot B at T2 becomes authoritative before delayed snapshot A at T1, the future store must transactionally compare and reject A. Phase 3A.4B supplies the pure stale/equal/newer semantics but no database concurrency mechanism.

Network and container collectors and their identity-normalization rules remain unimplemented.

Phase 3A.4C adds only the transport-independent systemd service unit-file inventory collector described in `docs/systemd-service-inventory.md`. Other service inventory sources remain unimplemented; service runtime and health observation also remain separate and unimplemented.

Phase 3A.4D adds only the transport-independent Debian/dpkg currently-installed binary-package collector described in `docs/dpkg-package-inventory.md`. Other package managers, update intelligence, vulnerability analysis, and package/service relationships remain unimplemented.
