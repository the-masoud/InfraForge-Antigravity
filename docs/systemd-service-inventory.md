# Linux systemd Service Unit-File Inventory Collector

## Exact semantic claim

One inventory item means only: a complete trusted systemd service unit-file enumeration reported this exact identity for the trusted server at the collection time.

It does not prove that a physical persistent file exists, the unit is loaded or active, a process is running, the service is healthy or failed, the application is reachable, a package remains installed, or remediation is appropriate. Aliases, templates, instances, generated/transient entries, runtime enablement, links, and escaped identities remain distinct exactly as reported.

Future service intelligence may correlate:

```text
Service Unit-File Inventory
    + Service Runtime State
    + Metrics
    + Logs
    + Alerts
    = Service Intelligence Context
```

Phase 3A.4C implements only the first input.

## Closed operation and trusted success

The collector invokes exactly one argument-free typed operation: `read_systemd_service_unit_files`. It has no filter, target name, executable, argument, path, or command input. The existing Linux system/hardware provider does not advertise services and does not plan this operation.

A future restricted adapter—not implemented here—must map the operation to one fixed, noninteractive, unfiltered, record-only full enumeration. `SUCCESS` must mean execution and transport completed and the adapter did not knowingly filter or truncate the scope.

The collector additionally requires a valid server and configuration, one valid UTC clock reading, successful executor result, non-nil stream, complete bounded read, successful close, valid context, strict complete parse, record and item bounds, and successful `inventory.Snapshot` construction before returning `available`.

## Input grammar and metadata

The complete stream contains zero or more records with exactly:

```text
UNIT_FILE STATE
UNIT_FILE STATE PRESET
```

LF and CRLF are supported, as is a final record without a newline. A zero-byte successful stream is authoritative empty inventory. Any non-zero blank record, header, footer, summary, extra column, unsafe control, malformed identity, partial read, overflow, or conflicting duplicate invalidates the complete enumeration. `SUCCESS` with nil output is a contract error, not empty inventory.

Identity is the exact bounded UTF-8 `.service` token. Case, punctuation, template syntax, aliases, instances, and systemd escape text are preserved; no alias resolution or escape decoding occurs.

The only emitted attributes are:

- `unit_file_state`
- `preset`, only when the third token is present

The preset sentinel `-` is preserved. Unknown safe bounded state and preset tokens are preserved without interpretation. In particular, `enabled-runtime` does not mean active and `masked` does not mean failed.

No runtime fields, PIDs, health, metrics, logs, unit bodies, `Exec*`, environment, commands, credentials, secrets, or property dumps are collected.

## Outcomes, bounds, and ownership

Denied and unavailable operation statuses return empty snapshots in the matching non-authoritative discovery state. Malformed, output-limit, and timed-out statuses return empty failed snapshots. Non-success output is closed but never parsed. Executor contract, read, close, byte-limit, parsing, and cancellation failures return no meaningful snapshot.

Raw output is limited while reading to at most 1 MiB. Total records are independently limited to 8,192, including duplicates. Unique items remain limited by `inventory.MaxSnapshotItems` (4,096), and the inventory snapshot constructor enforces its item and 4 MiB aggregate bounds. Identical duplicates deduplicate; conflicting duplicates fail.

Returned snapshots inherit deterministic identity sorting and defensive ownership from `internal/inventory`. They are directly compatible with authoritative reconciliation. A later complete absence may produce `Removed`, meaning only that the newer complete unit-file enumeration no longer reported the identity—not that software stopped or was uninstalled.

## Future transport and persistence boundary

```text
Authorized Server
    -> Credential Resolver
    -> Verified Transport
    -> Restricted Operation Adapter
    -> complete read_systemd_service_unit_files
    -> systemd Service Inventory Collector
    -> inventory.Snapshot
    -> inventory.Reconcile
    -> future transactional persistence
```

No part of that runtime chain, transport, persistence, scheduling, API, MCP, UI, AI reasoning, action, or remediation is implemented in this phase.
