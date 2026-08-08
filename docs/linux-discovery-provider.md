# Linux Discovery Provider Core

## Phase 3A.4A scope

Phase 3A.4A implements transport-independent Linux discovery for only:

- `system_information`
- `hardware_information`

It introduces no SSH or local-command transport. Tests use in-memory operation executors and never inspect the development workstation.

## Closed operation boundary

The provider selects from six numeric, explicitly validated `DiscoveryOperation` values:

1. `read_os_release`
2. `read_kernel_release`
3. `read_machine_architecture`
4. `read_hostname`
5. `read_online_cpu_list`
6. `read_memory_information`

An operation is not an executable, file path, argument list, or shell fragment. Unknown numeric values are rejected. There is no dynamic registration, command string, interpolation, pipe, redirect, script generation, `sudo`, or privilege escalation.

The future runtime boundary is:

```text
Authorized Server
      |
Credential Resolver
      |
Verified Transport
      |
Restricted Typed Discovery Operation Executor
      |
Linux Discovery Provider
      |
DiscoveryResult
      |
Persistence / Knowledge Orchestration
```

None of the runtime components above the typed executor exists in this phase.

`DiscoverySource` identifies the provider mechanism selected by trusted future composition code; it is not remote evidence and does not claim that a transport exists. The Linux provider is constructed with one source and rejects requests or raw results carrying any other source. This phase therefore does not fabricate `linux_ssh`: tests bind the provider to `local_agent` solely as a transport-independent contract value. Future runtime wiring must construct the provider with the actual verified executor mechanism.

## Capability planning

`system_information` owns:

- OS release semantics
- kernel release
- machine architecture
- hostname

`hardware_information` owns:

- online logical CPU count
- `/proc/meminfo` `MemTotal` converted to bytes

All listed observations are required for an `available` capability result in this phase. System information therefore requires valid OS identity, kernel release, machine architecture, and hostname evidence; hardware information requires both a valid online-CPU set and `MemTotal`. Valid evidence combined with any failed required observation is `partial`. With no valid evidence, homogeneous permission failures reduce to `denied`, homogeneous unavailability reduces to `unavailable`, and every other failure mixture reduces to `failed`. This reduction is independent of request and operation order.

Planning follows a fixed order. Request order cannot change operation or fact order, and requesting both capabilities executes the union once. Packages, services, networks, containers, and unknown future capabilities produce an explicit `unsupported` result and execute nothing.

## Fact vocabulary

System facts:

- `system.os_id`
- `system.os_name`
- `system.os_version_id`
- `system.kernel_release`
- `system.machine_architecture`
- `system.hostname`

Hardware facts:

- `hardware.online_logical_cpu_count`
- `hardware.mem_total_bytes`

Remote values never become categories or names.

The CPU count represents logical processors listed as online by the future fixed Linux operation. It is not a physical-core or total-installed-CPU count. `mem_total_bytes` represents Linux `MemTotal`, not installed DIMM capacity. Linux's `kB` value is converted using 1 KiB = 1024 bytes with checked integer multiplication.

## Parsing and safety

The OS-release parser treats input as data and never sources or evaluates it. It supports comments, `KEY=value`, unquoted values, single quotes, and the required double-quote escape rules. Duplicate keys and malformed lines reject the OS-release observation deterministically. Unknown keys do not become facts. Missing optional fields create no fact without invalidating otherwise sufficient OS identity.

`system.os_id` maps from `ID`; `system.os_name` prefers `PRETTY_NAME` and falls back to `NAME`; `system.os_version_id` maps from `VERSION_ID`. Either non-empty `ID` or the selected name is sufficient OS identity. No other fallback or shell-assignment semantics are implied.

All observation data must be valid UTF-8 and free of NUL and unsafe control characters. Kernel release, architecture, and hostname are single bounded values. CPU ranges reject malformed, reversed, overlapping, or overflowing ranges. Memory parsing requires exactly one valid `MemTotal` using the `kB` unit and rejects missing, duplicate, malformed, negative-looking, unsupported-unit, and overflowing values.

## Bounds and outcomes

Operation output is streamed through a limit of at most 1 MiB and reads at most limit-plus-one bytes. Aggregate raw observations use the existing 4 MiB limit; normalized facts use the existing 4096-fact limit. Output is rejected rather than truncated when truncation would change meaning.

The aggregate budget counts only complete observations retained in the raw result. Rejected attempts remain independently bounded to at most one operation limit plus one byte, and the closed six-operation plan bounds total attempted work. Scheduling stops once retained observations consume the aggregate budget; rejected or partial payloads are never retained.

Capability outcomes are typed as available, partial, unavailable, denied, unsupported, or failed. Typed issue codes distinguish unavailable sources, permission denial, malformed evidence, output limits, operation timeout, and executor failure. Raw errors and remote output are not stored in issue summaries. A future streaming executor must honor the supplied operation context for both observation setup and output reads. It transfers ownership of an `io.ReadCloser` to the provider; the provider keeps that context active until bounded reading finishes and closes the stream on every return path. A terminal non-EOF read or close error rejects the observation rather than accepting partial evidence.

Valid facts survive unrelated operation failures. A capability is partial when some evidence is valid and other required observations fail. Parent cancellation or deadline stops further planning and remains detectable through `context.Canceled` or `context.DeadlineExceeded`; an operation timeout is recorded as an operation issue while a still-valid parent request may continue.

One injected clock supplies a single UTC collection time for the complete run. Facts are sorted by canonical system-then-hardware category order and then by fact name. Duplicate observations are rejected for that semantic source; identical canonical facts are deduplicated and conflicting duplicates fail normalization.

## Inventory lifecycle requirement for Phase 3A.4B

Packages, services, network interfaces, routes, and containers must not be persisted until Phase 3A.4B defines snapshot, reconciliation, and removal semantics. Writing one current fact per resource without reconciliation could leave removed infrastructure permanently represented as current knowledge.

## Explicitly not implemented

Phase 3A.4A adds no SSH transport, local-command transport, credentials, private-key handling, host-key verification, server authorization runtime, packages, services, network inventory, containers, persistence orchestration, reconciliation, scheduler, worker, MCP, API, UI, AI runtime, controlled action, or remediation.
