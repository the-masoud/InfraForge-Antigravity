# Phase 4 operations and administration

Phase 4 completes the four operational priorities recorded in README section
29: administration, policy-aware scheduling, OAuth interoperability, and
operational maturity. It does not add AI action execution, recurring discovery,
or a second source of infrastructure intelligence.

## Deployment and upgrade

1. Stop the existing InfraForge process.
2. Create and verify an offline copy of the data directory and master key. Keep
   the key separate from database backups.
3. Run `infraforge config check` with the production configuration.
4. Run `infraforge migrate status`. Migration 0010 is additive to schema 9.
5. Run `infraforge migrate up`. InfraForge creates a verified pre-migration
   backup before applying migration 0010.
6. Start the new binary with `infraforge serve --config <path>`.
7. Verify `/healthz`, authenticated `/readyz`, authentication, one server read,
   OAuth metadata, and a backup restore drill in an isolated directory.

Production listeners require TLS and an HTTPS external URL. Restrict the
listener and `/metrics` with the configured source networks. Do not deploy a
development-generated key in production.

## Administration API

All routes require a session/CSRF token or an appropriately scoped service
principal and repeat permission checks server-side.

- Users: `GET/POST /api/users`, `PUT /api/users/{id}`.
- Tokens: `GET/POST /api/tokens`, rotate or revoke by ID.
- OAuth clients: list and revoke; public clients register through the OAuth
  dynamic-registration endpoint.
- Roles and permissions: custom-role CRUD plus permission discovery.
- Server groups: CRUD and membership replacement with revision checks.
- Credential profiles: create/list/delete and assign to a server.
- Policies, approvals, monitors, jobs, alert rules, alert destinations, and
  audit records: authenticated management and bounded read paths.

Collections enforce a maximum page size and return `nextCursor` plus `more`.
Clients must not use an item name or array offset as a cursor.

## Controlled jobs

Job target membership is copied into `job_version_targets`; later group edits
do not mutate that version. New specifications create a new immutable version.
Canary and batch numbers are deterministic. `stop_on_failure` prevents later
batches from being claimed after a failed, cancelled, or unknown earlier
batch. Each remote run remains its own short transaction and mutation lock.

Scheduled mutations are deliberately narrower than manual execution: one
explicit server, a current approval, an expiry, and a finite run count. Group
jobs are read-only. A rule, target, schedule, or revision change is revalidated
instead of inheriting a previous authorization decision.

Retained stdout/stderr is encrypted and permission-restricted. The job details
API never returns output unless `output=1` is explicitly requested by a
principal with `operations.read`.

## OAuth lifecycle

InfraForge publishes protected-resource and authorization-server metadata,
requires S256 PKCE, validates exact registered redirects before displaying
consent, stores only token hashes, rotates refresh tokens once, and supports
token/client revocation. A revoked client revokes its tokens and consents.
Native clients may use loopback HTTP redirect URIs; other clients require
HTTPS. Public clients use `token_endpoint_auth_method=none` and must not treat
their client ID as a secret.

## Credential sources

- `encrypted`: password, private key, or private key plus OpenSSH user
  certificate encrypted by the InfraForge vault.
- `environment`: only a named `INFRAFORGE_SECRET_*` variable; the value is not
  stored or returned.
- `protected_file`: an absolute regular file. On Unix, group/other permissions
  must be zero. Content is read only when the assigned server is used.
- `ssh_agent`: signs through `SSH_AUTH_SOCK`; no private key is stored.

All sources still require the server's pinned host fingerprint and target CIDR
policy. Windows named-pipe agent support depends on a compatible Unix-socket
bridge; a missing or inaccessible agent fails closed. Cloud-specific secret
manager SDKs are not bundled; operators can inject a short-lived protected
environment or file reference until a provider-specific adapter is added.

## Key rotation and recovery

Run rotation only while InfraForge is stopped:

```text
infraforge key rotate --new-key-file <protected-file> --config <config.toml>
```

The database must already be at the latest schema. The command first creates a
checksum- and integrity-verified backup, then re-encrypts every registered
encrypted column in one transaction. Any corrupt value or write failure rolls
back the whole operation. The replacement file contains exactly 32 raw bytes
or base64 for 32 bytes. After success, install it through the normal production
master-key mechanism, start InfraForge, validate decryption, and only then
retire the old key. Recovery means restoring the retained verified backup and
using the old key.

## Alerts and releases

Generic destinations receive the signed InfraForge alert envelope. Slack
destinations receive a bounded text payload. Both retain InfraForge HMAC and
event-ID headers, HTTPS enforcement, retry, and deduplication behavior. SMTP
and additional vendor adapters remain future work.

The release workflow produces trimpath Windows/Linux binaries, SHA-256 files,
CycloneDX SBOMs, and GitHub build-provenance attestations. A release restore
drill covers fresh migration, schema-9 upgrade, backup verification, and
prototype adoption. Operators should additionally rehearse restore with a copy
of their own data before upgrading production.

## Security invariants

- No profile endpoint returns secret material or an authorization header.
- OAuth codes and rotating refresh tokens are single use.
- Hidden UI controls are not an authorization boundary.
- Mutating jobs require policy checks; scheduled mutation also requires bounded
  approval.
- Group snapshots are immutable and later batches stop safely on failure.
- Logs remain bounded and redacted; job output remains encrypted and separately
  permissioned.
- Backups exclude the master key.
