# Executable Linux Discovery Vertical Slice

Phase 3A.5 executes the eight existing closed Linux discovery operations through one verified SSH connection and a new SSH session per operation. Discovery callers provide only a typed `DiscoveryOperation`; all remote specifications are fixed in code and accept no arguments, filters, paths, or command fragments.

The transport reuses InfraForge's existing password/private-key authentication and pinned SHA-256 host-key verification. Missing or changed host trust fails closed. It uses the maintained `golang.org/x/crypto/ssh` dependency with its default crypto policy and enables no PTY, shell, forwarding, sudo, or mutation.

`Observe` drains stdout and stderr separately under hard bounds, waits for final remote completion, checks exit status, performs bounded dpkg normalization, and only then returns `SUCCESS` with an owned completed reader. stderr remains diagnostic-only and is never returned to collectors.

The dpkg operation emits a fixed four-field machine stream containing `${db:Status-Abbrev}`, package, architecture, and version. Only exact `ii ` records are normalized to the existing three-field collector grammar. Residual configuration and all other non-installed states are excluded; malformed raw records fail the operation.

The explicit `infraforge discovery probe` command requires environment-provided target, pinned fingerprint, target CIDRs, and authentication configuration. Secrets are never accepted as command-line arguments or printed. It uses the same production connector, executor, runner, provider, and collectors.

Normal product discovery starts from a stored server through `POST /api/servers/{id}/discover`. InfraForge resolves its encrypted credential internally, requires the pinned host identity, applies the authorized target CIDRs, executes the same restricted runner, and persists successful facts and authoritative service/package inventories. Each inventory scope reconciles in its own atomic transaction, so an unavailable enumeration preserves the previous scope. A bounded discovery run records success, partial success, or safe failure classification. No scheduler, generic command API, reasoning-provider integration, action, or remediation is included.

Current intelligence is available through `GET /api/servers/{id}/intelligence`, with paginated inventories at `GET /api/servers/{id}/inventory/services` and `/inventory/packages`. The embedded server-details UI provides Discover Now, discovery status, canonical system/hardware facts, service inventory, package inventory, and deterministic findings.

Required probe variables:

- `INFRAFORGE_PROBE_SERVER_ID`
- `INFRAFORGE_PROBE_HOST`
- `INFRAFORGE_PROBE_PORT`
- `INFRAFORGE_PROBE_USERNAME`
- `INFRAFORGE_PROBE_HOST_FINGERPRINT`
- `INFRAFORGE_PROBE_TARGET_CIDRS`
- `INFRAFORGE_PROBE_AUTH_TYPE=password|private_key`
- `INFRAFORGE_PROBE_PASSWORD`, for password authentication
- `INFRAFORGE_PROBE_PRIVATE_KEY_FILE` and optional `INFRAFORGE_PROBE_KEY_PASSPHRASE`, for private-key authentication

The probe has no defaults and never performs trust-on-first-use.
