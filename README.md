# InfraForge

InfraForge is a small, self-hosted control plane that lets authorized people
and MCP-compatible AI clients inspect and operate Linux servers over SSH.

The project is written in Go, uses SQLite, embeds its web interface and database
migrations, and is distributed as one executable. It is intended for Codex,
Claude, ChatGPT-compatible MCP clients, and other clients that support
Streamable HTTP or local STDIO MCP servers.

This document is both the operator guide and the project handoff. It explains
the original goal, the implementation completed so far, the security model,
how to run and test it, and the remaining work.

When handing the repository to another AI assistant, instruct it to read this
file and `SECURITY.md`, inspect the referenced implementation before changing
behavior, preserve existing data, and treat the “Foundations present but not
complete” and “Recommended next development plan” sections as the source of
truth for unfinished work.

> **Security warning**
>
> InfraForge stores SSH credentials and can modify remote machines. Do not
> expose a development instance to the internet. Use least-privilege SSH
> accounts, restrictive policies, TLS, network allowlists, reviewed approvals,
> protected backups, and a separately protected master key.

## 1. Project goal

The original goal is to provide a lightweight server-management application
with these properties:

1. A human administrator can add Linux servers from a simple web UI.
2. SSH passwords and private keys are encrypted before being written to SQLite.
3. Codex, Claude, and other AI clients connect through MCP.
4. AI clients can inspect status, read files, run constrained commands, and
   perform approved changes.
5. Mutating actions are denied unless an explicit policy permits them.
6. High-risk changes require approval from another authorized operator.
7. Health checks and command jobs survive application restarts.
8. The application remains a single Go binary with no external database or UI
   runtime.
9. Configuration, migrations, backups, logging, and production startup fail
   safely instead of silently accepting an unsafe state.

InfraForge is not intended to replace a full configuration-management platform
such as Ansible, Salt, or Puppet. Its current scope is inventory, health
monitoring, guarded SSH/SFTP operations, durable single-command jobs, approvals,
and MCP access.

## 2. Current implementation status

The current development application version is `0.6.0` (Phase 6). The SQLite schema version is `12`.

### Implemented

- One Go executable containing the web UI, HTTP API, MCP server, scheduler, and
  migrations.
- Independent lease-controlled background metrics collection with immutable
  SQLite samples for every enabled managed server.
- SQLite in WAL mode with foreign keys, busy timeout, integrity checks, and
  verified forward-only migrations.
- Existing prototype database adoption without destroying server, credential,
  or audit data.
- Password-only local administrator login.
- Argon2id password hashing.
- 12-hour browser sessions with a 30-minute idle timeout.
- HttpOnly and SameSite session cookies, CSRF protection, request IDs, login
  throttling, CSP, COOP, CORP, and production HSTS.
- Built-in administrator, operator, viewer, and auditor roles.
- Scoped, expiring, revocable service tokens stored only as SHA-256 hashes.
- OAuth authorization-code/PKCE, consent, refresh rotation, revocation, and dynamic client registration for interactive MCP clients.
- Encrypted SSH passwords, private keys, key passphrases, webhook secrets, and
  retained job output.
- Case-insensitive unique server names.
- Optimistic server revisions through `If-Match`.
- Archive-first server removal and exact-name permanent-deletion confirmation.
- Explicit SSH host-key approval and pinning. Unknown keys are not trusted
  automatically, and changed keys are rejected.
- SSH destination CIDR policy checks and DNS-rebinding protection.
- Deny-by-default remote mutation policies.
- Payload-bound approvals with separation of duties.
- Structured executable-plus-argument command execution.
- Administrator-only break-glass shell execution with justification and
  approval.
- Durable jobs, immutable job versions, scheduler leases, cancellation,
  timeouts, read-only retries, and per-server mutation serialization.
- Health monitoring history, alert records, and HMAC-signed webhooks.
- Authenticated server-observability views for overview, hardware, storage,
  network interfaces, read-only services, bounded/redacted journal logs, and
  monitoring history.
- Encrypted command output capped at 64 KiB per stream.
- Prometheus metrics protected by authentication, permission checks, and the
  network allowlist.
- MCP tools, resources, and prompts filtered by the authenticated principal.
- Persistent operational log evidence normalization, redaction, windowed deduplication, and cursor pagination.
- Typed infrastructure relationships tracking (observed facts vs inferred graph edges with confidence and expiration).
- Opt-in background recurring discovery scheduler with minimum interval, lease controls, and coalescing.
- Online backups, automatic pre-migration backups, checksums, manifests,
  integrity verification, retention, and offline restore.
- Windows and Linux CI, Linux race tests, vulnerability scanning, migration
  fixtures, and real Linux SSH/SFTP integration tests.
- Log redaction for password, token, credential, cookie, secret, authorization,
  and private-key material.

### Deliberately disabled or limited

- MFA/2FA is disabled. The login UI accepts only username and password.
- Scheduled mutations are limited to one explicit server and require an
  approved immutable version with bounded expiry and run count. Group jobs
  remain read-only.
- `server_exec` is retained only as a break-glass tool. Normal automation
  should use `server_run`.
- Reverse database migrations are not supported. Rollback means restoring a
  verified backup.

### Foundations present but not complete

- Generic signed webhooks and Slack destinations are supported; SMTP and other
  chat-specific adapters remain future integrations.
- Credential profiles support encrypted values, protected files/environment
  references, SSH agents, and OpenSSH user certificates. Cloud-vendor secret
  manager SDK adapters remain future integrations behind the same profile
  boundary.
- Group mutations, multi-step playbooks, high availability, OIDC federation,
  SCIM, and reverse migrations remain intentionally out of scope.
- Authenticated management workflows have embedded asset and API/store tests;
  a full cross-browser Playwright matrix remains a future CI enhancement.

## 3. Architecture

```mermaid
flowchart LR
    Human["Administrator / operator"] -->|"HTTPS + session + CSRF"| HTTP["Go HTTP server"]
    Agent["Codex / Claude / MCP client"] -->|"Streamable HTTP + OAuth or bearer token"| MCP["MCP server"]
    LocalAgent["Local MCP client"] -->|"STDIO"| MCP

    HTTP --> Identity["Identity and RBAC"]
    HTTP --> Policy["Policy and approvals"]
    HTTP --> Jobs["Durable scheduler"]
    MCP --> Identity
    MCP --> Policy
    MCP --> Jobs

    Identity --> DB[("SQLite")]
    Policy --> DB
    Jobs --> DB
    HTTP --> DB
    MCP --> SSH["SSH/SFTP manager"]
    Jobs --> SSH
    SSH --> Linux["Authorized Linux servers"]

    Vault["AES-GCM vault"] --> DB
    Backup["Verified backup engine"] --> DB
```

### Main packages

| Path | Responsibility |
|---|---|
| `cmd/infraforge` | CLI, startup lifecycle, HTTP/STDIO modes, graceful shutdown |
| `internal/actions` | Contracts for policy-controlled actions (PolicyValidator, Authorizer, Executor, Verifier, AuditRecorder) |
| `internal/alerts` | Alert rules, evaluation state machine, transition service, checkpoints, webhooks |
| `internal/config` | Defaults, TOML, environment, CLI precedence, validation, redaction |
| `internal/discovery` | Core discovery contracts, providers, normalizers, fact definitions |
| `internal/discovery/linux` | SSH-based read-only Linux host fact, systemd, and dpkg extraction |
| `internal/discovery/linuxrun` | Discovery execution pipeline with timeout handling and safety bounds |
| `internal/discoveryapp` | Service layer coordinating manual and recurring discovery runs |
| `internal/domain` | Core domain models, entities, enums, relationship types, error definitions |
| `internal/identity` | Password hashing (Argon2id), sessions, login throttling, tokens, OAuth 2.0 PKCE |
| `internal/inventory` | Fact extraction, systemd service collection, dpkg package collection, inventory reconciliation |
| `internal/jobs` | Durable scheduler, leases, retries, cancellation, alert delivery |
| `internal/knowledge` | Continuous infrastructure knowledge contracts and pipeline definitions |
| `internal/logintelligence` | System log parser, sensitive value redaction, signature generation, windowed aggregation |
| `internal/logsafe` | Structured-log secret redaction wrapper |
| `internal/mcpserver` | MCP tools, resources, prompts, and per-principal visibility filtering |
| `internal/metrics` | Independent lease-controlled background host metrics collector |
| `internal/observability` | Server overview, system stats, health history, aggregated health views |
| `internal/policy` | Policy matching, approvals, payload digests, target-network CIDR checks |
| `internal/reasoning` | Provider-neutral AI reasoning analyzer contracts, prompt assembly, validation |
| `internal/reasoning/openaicompat` | Hardened HTTPS client adapter for OpenAI-compatible LLM endpoints |
| `internal/reasoningapp` | Service layer coordinating reasoning runs, context assembly, and persistence |
| `internal/sshx` | SSH, SFTP, structured commands, host-key verification, break-glass shell security |
| `internal/store` | SQLite repositories, migrations 0001–0012, backups, jobs, monitoring, alerts |
| `internal/vault` | AES-GCM encryption using the InfraForge master key |
| `internal/webui` | HTTP API, authentication middleware, security headers, embedded Web UI |

## 4. Repository layout

```text
InfraForge/
├── cmd/infraforge/
│   ├── main.go
│   └── main_test.go
├── internal/
│   ├── config/
│   ├── domain/
│   ├── identity/
│   ├── jobs/
│   ├── logsafe/
│   ├── mcpserver/
│   ├── policy/
│   ├── sshx/
│   ├── store/
│   │   ├── migrations/
│   │   │   ├── 0001_baseline.sql
│   │   │   ├── 0002_identity_rbac.sql
│   │   │   ├── 0003_policy_approvals.sql
│   │   │   └── 0004_monitoring_jobs.sql
│   │   └── testdata/
│   ├── vault/
│   └── webui/
│       └── web/
├── scripts/
│   ├── run-local-secure.ps1
│   └── run-wsl-ssh-integration.ps1
├── .github/workflows/ci.yml
├── config.example.toml
├── config.production.example.toml
├── SECURITY.md
├── go.mod
└── README.md
```

## 5. Requirements

### Build requirements

- Go `1.25.12` or newer in the Go 1.25 release line.
- Git only if source control is being used.
- Node.js is not required to run InfraForge. It was used only to syntax-check
  the embedded JavaScript during development.

### Runtime requirements

- Windows or Linux.
- Network access from the InfraForge host to authorized SSH targets.
- Linux targets with an SSH server.
- A writable, protected data directory.
- TLS certificate and key for a production non-loopback listener.

## 6. Build and test

### Windows PowerShell

```powershell
go mod download
go test ./...
go vet ./...
go build -trimpath -ldflags "-s -w -X main.version=0.5.0" `
  -o dist\infraforge.exe .\cmd\infraforge
```

### Linux

```bash
go mod download
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=0.5.0" \
  -o dist/infraforge ./cmd/infraforge
```

### Full verification used for this version

```powershell
go test ./...
go vet ./...
govulncheck ./...
node --check internal\webui\web\app.js
.\scripts\run-wsl-ssh-integration.ps1
```

The Linux race suite is:

```bash
go test -race ./...
```

The completed verification for the current code produced:

- all Go tests passed;
- `go vet` passed;
- Linux race tests passed;
- `govulncheck` reported zero reachable vulnerabilities;
- the real Linux SSH/SFTP suite passed;
- the JavaScript syntax check passed;
- authenticated browser login and server CRUD checks passed;
- backup creation and verification passed.

## 7. First development start

### Option A: helper script on Windows

```powershell
.\scripts\run-local-secure.ps1
```

The script builds or uses the configured executable, creates protected local
secrets, bootstraps `admin` when needed, and starts the application.

### Option B: manual setup

Create a data directory and a protected password file. The password must be at
least 14 characters. Do not put it directly in a CLI argument.

```powershell
New-Item -ItemType Directory -Force .tmp\local-data | Out-Null
$password = -join ((1..32) | ForEach-Object {
  [char](Get-Random -Minimum 33 -Maximum 126)
})
[IO.File]::WriteAllText("$PWD\.tmp\admin-password.txt", $password)

.\dist\infraforge.exe admin bootstrap `
  --username admin `
  --password-file .tmp\admin-password.txt `
  --data-dir .tmp\local-data

.\dist\infraforge.exe serve --data-dir .tmp\local-data
```

Open:

```text
http://127.0.0.1:8741/
```

Sign in with:

```text
Username: admin
Password: the value from the protected password file
```

MFA is not required. Store the password in a password manager, then remove the
temporary bootstrap file.

### Existing local development instance

The current workspace instance uses:

```text
Configuration: .tmp/fresh-runtime-20260729/config.toml
Data:          .tmp/fresh-runtime-20260729/data
Username:      admin
Password file: .tmp/local-auth/admin.token
URL:           http://127.0.0.1:8741/
MCP URL:       http://127.0.0.1:8741/mcp
```

Do not copy the actual password into this README or source control.

Run it with:

```powershell
.\dist\infraforge.exe serve `
  --config .tmp\fresh-runtime-20260729\config.toml
```

If an old account still has MFA metadata, disable it while InfraForge is
stopped:

```powershell
.\dist\infraforge.exe admin disable-mfa `
  --username admin `
  --config .tmp\fresh-runtime-20260729\config.toml
```

This removes the account's MFA factors and revokes its existing sessions.

## 8. CLI reference

```text
infraforge [serve] [options]
infraforge mcp-stdio [options]
infraforge config check [options]
infraforge config show [options]
infraforge migrate status [options]
infraforge migrate up [options]
infraforge admin bootstrap --username <name> --password-file <file> [options]
infraforge admin disable-mfa --username <name> [options]
infraforge backup create [options]
infraforge backup list [options]
infraforge backup verify --file <database> [options]
infraforge backup restore --file <database> [options]
infraforge version
infraforge help
```

Important behavior:

- `serve` starts the UI, API, HTTP MCP endpoint, and scheduler.
- `mcp-stdio` runs MCP over stdin/stdout for a trusted local process.
- Normal startup refuses to run until at least one user exists.
- `config show` redacts secrets.
- `config check` validates configuration, directories, TLS, master-key format,
  migrations, and database access without starting HTTP.
- `migrate up` never performs reverse migrations.
- `backup restore` requires exclusive/offline database access.

## 9. Configuration

Configuration precedence is deterministic:

1. compiled defaults;
2. optional TOML file;
3. environment variables;
4. CLI flags.

Use `--config` or `INFRAFORGE_CONFIG` to select the TOML file.

### Supported TOML

```toml
mode = "development"
data_dir = ""
listen = "127.0.0.1:8741"
external_url = "http://127.0.0.1:8741"
log_level = "info"
log_format = "text"
tls_cert_file = ""
tls_key_file = ""
allowed_networks = "127.0.0.0/8,::1/128"
database_busy_timeout = "5s"
shutdown_timeout = "10s"
metrics_interval = "60s"
migration_mode = "auto"
```

### Environment variables

| Variable | Meaning |
|---|---|
| `INFRAFORGE_MODE` | `development` or `production` |
| `INFRAFORGE_CONFIG` | Configuration-file path |
| `INFRAFORGE_DATA_DIR` | SQLite, backups, and development key directory |
| `INFRAFORGE_LISTEN` | Listener host and port |
| `INFRAFORGE_EXTERNAL_URL` | User/client-facing base URL |
| `INFRAFORGE_LOG_LEVEL` | `debug`, `info`, `warn`, or `error` |
| `INFRAFORGE_LOG_FORMAT` | `text` or `json` |
| `INFRAFORGE_TLS_CERT_FILE` | TLS certificate path |
| `INFRAFORGE_TLS_KEY_FILE` | TLS private-key path |
| `INFRAFORGE_ALLOWED_NETWORKS` | Comma-separated client CIDRs |
| `INFRAFORGE_DATABASE_BUSY_TIMEOUT` | Positive bounded duration |
| `INFRAFORGE_SHUTDOWN_TIMEOUT` | Positive bounded duration |
| `INFRAFORGE_METRICS_INTERVAL` | Background sample interval; default `60s`, allowed `10s` to `24h` |
| `INFRAFORGE_MIGRATION_MODE` | `auto` or `manual` |
| `INFRAFORGE_MASTER_KEY` | 32 raw bytes or base64 for 32 bytes |
| `INFRAFORGE_MCP_TOKEN` | Deprecated token imported once as a 30-day legacy service token |
| `INFRAFORGE_ADMIN_TOKEN` | Deprecated compatibility setting |
| `INFRAFORGE_API_TOKEN` | Deprecated development-only compatibility setting |

Secrets are rejected in TOML and normal CLI flags. Use a protected environment
file, OS secret manager, or protected file workflow.

Inspect and validate:

```powershell
.\dist\infraforge.exe config show --config C:\InfraForge\config.toml
.\dist\infraforge.exe config check --config C:\InfraForge\config.toml
```

### Validation rules

- Production requires `INFRAFORGE_MASTER_KEY`.
- Production `external_url` must use HTTPS.
- A non-loopback listener requires both a TLS certificate and key.
- Certificate and key must be configured together.
- Development may generate `master.key`, but only for a loopback listener.
- Listener host and port must be valid.
- Data and TLS paths are normalized to absolute paths.
- Timeouts must be positive and bounded.
- `allowed_networks` must contain valid CIDRs.
- Configuration errors identify the setting without printing secret values.

## 10. Data, encryption, and database layout

The configured data directory normally contains:

```text
data-dir/
├── infraforge.db
├── infraforge.db-wal
├── infraforge.db-shm
├── master.key                 # development only
└── backups/
    ├── <backup>.db
    └── <backup>.db.manifest.json
```

The vault uses AES-GCM. The database stores ciphertext, not plaintext SSH
passwords, private keys, key passphrases, webhook secrets, or retained command
output.

Production does not generate `master.key`. The master key must come from
`INFRAFORGE_MASTER_KEY`. A database backup without its matching master key
cannot decrypt encrypted records. Never store the production master key inside
the backup directory.

SQLite settings include:

- WAL journal mode;
- foreign keys enabled;
- configured busy timeout;
- migration checksum verification;
- `PRAGMA foreign_key_check` after migrations;
- `PRAGMA integrity_check` after migration and backup work.

## 11. Migrations

Migrations are embedded from `internal/store/migrations`.

| Version | Name | Purpose |
|---|---|---|
| `0001` | baseline | Prototype servers and audit tables |
| `0002` | identity RBAC | Revisions, users, roles, permissions, sessions, tokens, OAuth, groups |
| `0003` | policy approvals | Policies, approval requests/decisions, payload binding |
| `0004` | monitoring jobs | Monitors, history, jobs, versions, runs, alerts, webhooks, leases |

Each applied migration records:

- version;
- immutable name;
- SHA-256 checksum;
- application version;
- applied time;
- duration.

Startup fails if an applied migration's embedded checksum changes.

An existing prototype database without `schema_migrations` is inspected before
adoption. Unknown or partially modified schemas are rejected.

Commands:

```bash
infraforge migrate status --config /etc/infraforge/config.toml
infraforge migrate up --config /etc/infraforge/config.toml
```

With `migration_mode = "auto"`, `serve` creates a verified backup before
applying pending work. With `manual`, `serve` refuses to start until the
operator runs `migrate up`.

## 12. Human authentication and authorization

The current UI uses username and password only.

- Passwords are versioned Argon2id hashes.
- Sessions last at most 12 hours.
- Sessions expire after 30 minutes without activity.
- Session cookies are HttpOnly and SameSite=Strict.
- Production cookies are Secure.
- State-changing browser API requests require the matching CSRF token.
- Five failed attempts throttle the source and lock a known account for
  15 minutes.
- Authentication-method changes revoke existing sessions.

Built-in roles:

| Role | Intended access |
|---|---|
| administrator | All permissions |
| operator | Server operations, approvals, jobs, monitoring, audit |
| viewer | Inventory, read-only remote checks, monitoring |
| auditor | Inventory, monitoring, audit |

Permission names:

```text
servers.read
servers.manage
credentials.manage
operations.read
operations.write
operations.approve
jobs.read
jobs.manage
jobs.run
users.manage
policies.manage
audit.read
system.manage
```

## 13. Adding and managing servers

Use the dashboard's **Add server** button.

Required fields:

- display name;
- hostname or IP;
- SSH port;
- SSH username;
- password or private key.

Optional fields:

- private-key passphrase;
- comma-separated tags;
- notes;
- whether MCP tools may use the server.

Server names are unique case-insensitively. `Production` and `production`
cannot both exist.

Editing uses the server revision. REST clients must send:

```text
If-Match: <revision>
```

A stale revision receives `412 revision_conflict`.

Deletion behavior:

1. Archive is offered as the safe default.
2. Permanent deletion requires typing the exact server name.
3. Archive uses an `If-Match` revision.
4. Credentials are never returned by list/get APIs.

## 14. SSH safety model

### Host keys

InfraForge does not silently trust the first SSH host key.

1. The first check observes the fingerprint and returns an unapproved-key
   error.
2. A human explicitly approves that fingerprint.
3. InfraForge pins it to the server record.
4. A later changed fingerprint is rejected.

### Destination restrictions

Policies may contain allowed destination CIDRs. InfraForge:

1. resolves the hostname;
2. verifies every selected destination against policy;
3. dials the verified IP address directly.

This prevents the hostname from resolving to one allowed address during policy
evaluation and another address during SSH connection.

### Structured commands

Use `server_run` with:

```json
{
  "executable": "/usr/bin/systemctl",
  "arguments": ["status", "nginx"],
  "workingDirectory": "/",
  "risk": "read"
}
```

InfraForge quotes the executable and arguments as separate values. Do not join
untrusted input into one shell string.

`server_exec` accepts an arbitrary shell command and therefore remains an
administrator-only break-glass operation requiring justification, policy, and
approval.

### SFTP updates

`server_write_file` writes atomically. When modifying an existing file, pass
the SHA-256 returned by `server_read_file` as `expected_sha256`. InfraForge
rejects the update if the remote file changed after it was read.

## 15. Policies and approvals

Remote mutation is deny-by-default.

A policy can match:

- actor scope;
- token or user;
- target server;
- operation;
- executable;
- argument regular expression;
- remote path prefix;
- SSH destination CIDR;
- risk class;
- approval requirement;
- priority.

Path matching is boundary-aware. A policy for `/etc/nginx` does not
automatically allow `/etc/nginx-malicious`.

Approval rules:

- the requester cannot approve their own request;
- an approver must be an operator or administrator with approval permission;
- approval is bound to a SHA-256 digest of the immutable operation payload;
- changing the target, executable, arguments, path, or risk invalidates the
  approval;
- destructive approvals are consumed per run;
- validity is bounded by expiration and maximum run count.

Before any SSH operation, InfraForge must successfully write an attributed
`started` audit event. If that write fails, SSH is not attempted.

Audit events contain actor type/ID, request ID, source IP, policy decision,
approval ID, payload digest, and outcome.

## 16. Monitoring, durable jobs, alerts, and metrics

### Monitors

Current monitors target one server and support:

- fixed intervals;
- five-field cron schedules;
- explicit IANA timezone;
- timeouts;
- availability state;
- latency;
- root-disk usage;
- consecutive failure tracking;
- state transitions;
- 90-day health-history retention.

Group-target monitor expansion is not enabled yet.

### Jobs

Supported job types:

- `health_check`;
- structured command.

The scheduler uses a SQLite lease so only one process schedules work.

Important behavior:

- job definitions use immutable versions;
- submission returns job/run IDs immediately;
- mutations serialize per server;
- cancellation is persisted;
- output is encrypted and capped at 64 KiB per stream;
- retained output expires after 30 days;
- read-only checks may retry;
- mutations are never automatically retried when the remote outcome is
  unknown after a crash;
- interrupted mutations are marked `outcome_unknown`.

Automatic interval/cron scheduling is currently read-only.

### Alerts and webhooks

Alert-rule storage supports state, latency, disk, and repeated-failure
conditions.

Webhook deliveries include:

```text
X-InfraForge-Event-ID: <alert id>
X-InfraForge-Signature: sha256=<HMAC-SHA256 hex>
```

Webhook secrets are encrypted. Delivery uses deduplication and bounded
exponential retry.

### Metrics

```text
GET /metrics
```

The endpoint returns Prometheus text format and requires:

- authentication;
- `audit.read`;
- a source address allowed by `allowed_networks`.

## 17. MCP interface

InfraForge exposes:

```text
Streamable HTTP: http://127.0.0.1:8741/mcp
STDIO:           infraforge mcp-stdio --config <file>
```

HTTP MCP authentication uses either:

- a scoped service-token Bearer value; or
- OAuth authorization code with PKCE.

STDIO is a trusted local transport. It runs with broad local authority and
must be protected by OS account and filesystem permissions.

### MCP tools

| Tool | Type | Purpose |
|---|---|---|
| `servers_list` | local read | List non-secret inventory |
| `server_get` | local read | Get non-secret server details |
| `server_check` | remote read | SSH health check and optional host-key approval |
| `server_read_file` | remote read | Read a file up to 4 MiB and return metadata/SHA-256 |
| `server_list_directory` | remote read | List up to 500 directory entries |
| `server_run` | mutation/read by risk | Run executable plus argument array |
| `server_write_file` | mutation | Atomic SFTP file write with optional SHA-256 guard |
| `server_exec` | destructive | Administrator-only break-glass shell |
| `monitors_list` | read | List monitors |
| `monitor_get` | read | Get one monitor |
| `jobs_list` | read | List durable jobs |
| `job_submit` | mutation | Validate, queue, and return IDs |
| `job_status` | read | Read run status without output |
| `job_cancel` | mutation | Request durable cancellation |
| `approvals_list` | read | List visible approvals |
| `approval_status` | read | Read immutable binding and decision |

The tool list is filtered to the authenticated principal, but every handler
also repeats authorization server-side. Hidden tools are not the security
boundary.

### MCP resources

```text
infraforge://servers/{server}/status
infraforge://servers/{server-id}/history
infraforge://job-runs/{run-id}
infraforge://audit/recent
```

### MCP prompts

```text
diagnose_server
plan_safe_change
review_failed_run
```

## 18. Creating a service token

The current dashboard does not yet contain the complete token-management form.
Use the authenticated REST API.

PowerShell example:

```powershell
$base = "http://127.0.0.1:8741"
$password = Read-Host "Admin password" -MaskInput

$loginBody = @{
  username = "admin"
  password = $password
  totp = ""
} | ConvertTo-Json

$login = Invoke-RestMethod `
  -Method Post `
  -Uri "$base/api/auth/login" `
  -ContentType "application/json" `
  -Body $loginBody `
  -SessionVariable infraforgeSession

$tokenBody = @{
  name = "codex-local"
  permissions = @(
    "servers.read",
    "operations.read",
    "operations.write",
    "jobs.read",
    "jobs.run"
  )
  serverIds = @()
  sourceCidrs = @("127.0.0.0/8", "::1/128")
  maxConcurrency = 4
  expiresInDays = 30
} | ConvertTo-Json

$created = Invoke-RestMethod `
  -Method Post `
  -Uri "$base/api/tokens" `
  -WebSession $infraforgeSession `
  -Headers @{ "X-CSRF-Token" = $login.csrfToken } `
  -ContentType "application/json" `
  -Body $tokenBody

$created.secret
```

The secret is returned once. Store it in a secret manager or environment
variable. Only its hash and a short prefix are stored in SQLite.

Use narrower permissions, server IDs, CIDRs, concurrency, and expiry whenever
possible.

## 19. Connecting Codex

Current Codex clients support both STDIO and Streamable HTTP MCP servers.
Codex MCP configuration normally lives in `~/.codex/config.toml`; a trusted
project can use `.codex/config.toml`.

### Recommended HTTP configuration

Set the token in the environment:

```powershell
$env:INFRAFORGE_SERVICE_TOKEN = "ift_<secret>"
```

Add:

```toml
[mcp_servers.infraforge]
url = "http://127.0.0.1:8741/mcp"
bearer_token_env_var = "INFRAFORGE_SERVICE_TOKEN"
default_tools_approval_mode = "writes"
tool_timeout_sec = 120
enabled = true
```

Restart Codex and inspect the MCP server list. In the Codex terminal UI, use
`/mcp`.

### Local STDIO configuration

```toml
[mcp_servers.infraforge_local]
command = "C:\\absolute\\path\\to\\dist\\infraforge.exe"
args = [
  "mcp-stdio",
  "--config",
  "C:\\absolute\\path\\to\\config.toml"
]
default_tools_approval_mode = "writes"
tool_timeout_sec = 120
enabled = true
```

STDIO does not use a service token and should only be used when the local Codex
process is trusted to operate the InfraForge data directory.

Official Codex MCP reference:
[Model Context Protocol](https://learn.chatgpt.com/docs/extend/mcp.md).

## 20. Connecting Claude

### Claude Code

A project `.mcp.json` can use environment expansion:

```json
{
  "mcpServers": {
    "infraforge": {
      "type": "http",
      "url": "${INFRAFORGE_URL:-http://127.0.0.1:8741}/mcp",
      "headers": {
        "Authorization": "Bearer ${INFRAFORGE_SERVICE_TOKEN}"
      }
    }
  }
}
```

Set `INFRAFORGE_SERVICE_TOKEN`, restart Claude Code, and verify the server's
tools before enabling mutations.

### Claude and Claude Desktop remote connector

Remote custom connectors are added through **Settings → Connectors → Add custom
connector**. A cloud-hosted Claude client cannot reach your machine's
`127.0.0.1`; production InfraForge must be reachable over restricted HTTPS and
should use OAuth.

Claude's official remote-connector guidance:
[Getting Started with Custom Connectors Using Remote MCP](https://support.anthropic.com/en/articles/11175166-about-custom-integrations-using-remote-mcp).

InfraForge implements PKCE, interactive consent, refresh rotation, and
revocation. Production compatibility still depends on the chosen client's MCP
and OAuth behavior, so validate each client against a restricted staging URL
before authorizing operational scopes.

## 21. Connecting ChatGPT

The ChatGPT desktop app can add Streamable HTTP MCP servers through
**Settings → MCP servers → Add server**. Use the InfraForge `/mcp` URL, restart
the client, and authenticate with OAuth or a supported Bearer-token
configuration.

ChatGPT web does not read the local Codex `config.toml`. Hosted ChatGPT usage
requires a remote HTTPS deployment and an MCP-backed plugin or connector
enabled for the workspace. Packaging InfraForge as a distributable ChatGPT
plugin is not implemented in this repository.

Never expose a local development listener merely to make it reachable from a
cloud client.

## 22. HTTP API summary

Public:

```text
GET  /healthz
GET  /readyz
POST /api/auth/login
GET  /.well-known/oauth-protected-resource
GET  /.well-known/oauth-authorization-server
POST /oauth/register
POST /oauth/token
GET  /
GET  /app.js
GET  /styles.css
```

Authenticated:

```text
POST   /api/auth/logout
GET    /api/auth/me
POST   /api/auth/mfa/begin          # backward-compatibility endpoint; UI does not use MFA
POST   /api/auth/mfa/confirm        # backward-compatibility endpoint; UI does not use MFA
GET    /oauth/authorize
GET    /api/status
GET    /metrics

GET    /api/servers
POST   /api/servers
GET    /api/servers/{id}
PUT    /api/servers/{id}
DELETE /api/servers/{id}
POST   /api/servers/{id}/archive
POST   /api/servers/{id}/check
GET    /api/servers/{id}/status
GET    /api/servers/{id}/services
GET    /api/servers/{id}/logs
GET    /api/servers/{id}/report
GET    /api/servers/{id}/history

GET    /api/audit
GET    /api/users
POST   /api/users
GET    /api/tokens
POST   /api/tokens
DELETE /api/tokens/{id}
GET    /api/policies
POST   /api/policies
GET    /api/approvals
POST   /api/approvals
POST   /api/approvals/{id}/decision
GET    /api/monitors
POST   /api/monitors
GET    /api/monitors/{id}
GET    /api/jobs
POST   /api/jobs
GET    /api/job-runs/{id}
POST   /api/job-runs/{id}/cancel
GET    /api/alerts
POST   /api/alert-rules
POST   /api/webhooks

GET    /mcp
POST   /mcp
DELETE /mcp
```

API responses use JSON error messages and stable error codes where implemented.
Every response receives `X-Request-ID`. Clients may supply a bounded
`X-Request-ID`.

### Server observability endpoints

The status endpoint collects typed, read-only data over the existing restricted
SSH account. It reports hostname, operating system, kernel, uptime, latency,
CPU model/vendor/architecture/core and thread counts/current utilization, load
averages, RAM including cached memory, swap, filesystems, block devices, network
addresses, and traffic counters. The dashboard exposes this information in
Overview, Hardware, Storage, Network, Services, Logs, and Monitoring history
sections, including bounded load and storage-usage visualizations.

The services endpoint lists systemd units with active, substate, load,
enablement state, and a conservative `web`, `database`, `docker`, `system`, or
`other` category. It accepts optional `name`, `state`, and `category` filters.
It cannot start, stop, restart, enable, or disable services.

The logs endpoint accepts `lines` (1-200), `sinceMinutes` (1-1440), an optional
approved `service`, `severity=info|warn|error|critical`, `includeDebug`, and
`scope=system|application`. `system` is the default safe
mode and drops detected HTTP access-event dumps. `application` retains those
events only after recursive sanitization. Nested JSON request/response headers,
authorization, cookies, user agents, origins, referers, remote addresses,
forwarded addresses, hosts, credentials, tokens, private/SSH keys, and secret
environment-style fields are removed or replaced with `[REDACTED]`. Plain-text
logs receive equivalent pattern-based sanitization. Authentication-related
units remain denied, DEBUG is excluded unless explicitly requested, individual messages are truncated, aggregate output is
capped, and every observability handler repeats RBAC, policy, target-network,
and audit checks before SSH is attempted.

The JSON report endpoint produces stable top-level `server`, `overview`,
`hardware`, `storage`, `network`, `services`, `recentLogs`, and `security` sections. Service
and severity counts accompany bounded failed-service and sanitized-log data.
It never exports stored SSH credentials, environment variables, process
arguments, authorization material, or unbounded command output. PDF export is
reserved for a later phase.

Set `INFRAFORGE_REAL_REPORT_DATA_DIR` to an existing InfraForge data directory
and run `go test ./internal/webui -run '^TestRealServerExportReport$' -count=1`
to validate the export against a configured real server. The test builds the
same report used by the HTTP handler, keeps decrypted SSH material only in
memory, and verifies that credentials and private-key markers are absent.

### Phase 2A metrics collection engine

InfraForge runs a background collector independently of the UI. It obtains a
SQLite scheduler lease, immediately samples every enabled managed server, and
then repeats at `metrics_interval` (60 seconds by default). Collection uses the
existing read-only SSH account and typed, allowlisted observability commands;
it does not require or attempt sudo. Work is bounded by per-server timeouts and
limited concurrency, so an unavailable server cannot block the entire cycle.

Each successful collection writes one immutable row to `metrics_samples` with
the UTC timestamp, CPU percentage, memory used/total, swap used, 1/5/15-minute
load averages, highest utilization percentage among real filesystems, summed
interface RX/TX byte counters, failed systemd-service count, and SSH latency.
Verbose process, service, log, credential, and command-output data is never
stored in metric rows. Network values are cumulative host counters, not rates;
future range queries can calculate rates from adjacent samples.

Configure the interval in TOML with `metrics_interval = "60s"`, through
`INFRAFORGE_METRICS_INTERVAL`, or with `--metrics-interval 60s`. Values from 10
seconds through 24 hours are accepted. CLI settings override environment and
TOML settings as with other configuration.

Phase 2A deliberately delivered no chart API, UI charts, alert evaluation,
notifications, aggregation, or AI analysis. Phase 2B adds only the bounded
history API and charts on top of those samples.

### Phase 2B historical metrics API and charts

Authenticated users with `jobs.read` can query bounded history with
`GET /api/servers/{id}/metrics`. Named ranges are `1h`, `6h`, `24h`, `7d`, and
`30d`; custom RFC3339 `start` and `end` values are accepted together up to 30
days. The optional `limit` is restricted to 2–500 points. Responses use UTC
timestamps and carry an explicit units map; the UI converts timestamps to the
browser's local time.

The default downsampling targets are approximately 60 points for one hour, 120
for six hours, 144 for 24 hours, 168 for seven days, and 180 for 30 days. CPU,
memory used, disk usage, load, and latency are averaged per bucket. CPU, disk,
and latency also expose bucket minima and maxima. Memory total and failed
service count use the latest value in each bucket. Network RX/TX are converted
from cumulative counters to bytes per second before aggregation. Zero-duration
intervals and counter decreases caused by reboot, reset, or rollover are
returned as missing gaps rather than false zero traffic.

History SQL is parameterized, server-scoped, timestamp-bounded, capped at
50,000 source rows, and uses the existing
`idx_metrics_samples_server_time(server_id, timestamp)` index. No samples are
deleted. At a 60-second interval, one server produces 525,600 rows per year;
allow roughly 75–150 MB per server-year including SQLite/index overhead,
depending on timestamp and page utilization. A future approved retention phase
should keep recent raw samples, persist hourly/daily rollups, verify backups,
and only then remove expired raw rows. Phase 2B does not implement retention,
alerts, notifications, remediation, or AI analysis.

Metrics collection ignores virtual loop devices and tracks real storage
filesystems only. The shared storage policy excludes `/dev/loop*`, `squashfs`,
temporary kernel/runtime filesystems, and clearly virtual block devices while
retaining disks, partitions, LVM/device-mapper volumes, and persistent formats
such as ext4, XFS, Btrfs, and ZFS.

The hardware view also includes an optional thermal-zone temperature, process
count, and bounded top-five CPU and memory process summaries. Process entries
contain only PID, user, executable name, utilization, and RSS; command lines and
environments are deliberately never collected.

## 23. Health and startup lifecycle

```text
GET /healthz
```

Returns process liveness without configuration or database details.

```text
GET /readyz
```

Returns `200` only after configuration, vault, database, migrations, integrity
checks, repositories, and services are ready. Otherwise it returns `503` with a
stable non-secret reason.

Startup order:

1. Parse configuration selectors.
2. Load TOML, environment, and CLI overrides.
3. Validate configuration.
4. Create and verify the data directory.
5. Initialize structured redacting logging.
6. Load the encryption key.
7. Open SQLite with WAL, foreign keys, and busy timeout.
8. inspect/apply migrations.
9. Run integrity checks.
10. Initialize identity, policy, repositories, SSH, jobs, and metrics collector.
11. Mark readiness true.
12. Start HTTP/MCP listeners.

Shutdown:

1. stop accepting requests;
2. drain active work for `shutdown_timeout`;
3. stop scheduler work;
4. checkpoint WAL;
5. close SQLite.

## 24. Backups and restore

Create and inspect:

```bash
infraforge backup create --config /etc/infraforge/config.toml
infraforge backup list --config /etc/infraforge/config.toml
infraforge backup verify \
  --file /var/lib/infraforge/backups/manual-v4-<timestamp>.db \
  --config /etc/infraforge/config.toml
```

Every manifest records:

- database filename;
- SHA-256;
- source and target migration versions;
- application version;
- UTC timestamp;
- integrity result.

Backup creation checkpoints WAL, uses a consistent SQLite snapshot, opens the
backup independently, runs `PRAGMA integrity_check`, and writes the manifest.

Automatic pre-migration backups keep the latest five by default. Older
automatic backups are removed only after the migrated database passes
verification.

Restore is offline:

```bash
sudo systemctl stop infraforge
infraforge backup verify \
  --file /secure/infraforge-backup.db \
  --config /etc/infraforge/config.toml
infraforge backup restore \
  --file /secure/infraforge-backup.db \
  --config /etc/infraforge/config.toml
sudo systemctl start infraforge
curl --fail https://infraforge.internal.example:8741/readyz
```

The previous database is retained as
`infraforge.db.before-restore-<timestamp>`. Keep it until the restored
application has been verified.

Back up the master key separately. Regularly test restoration on an isolated
machine.

## 25. Production deployment

Example:

```toml
mode = "production"
data_dir = "/var/lib/infraforge"
listen = "10.20.0.15:8741"
external_url = "https://infraforge.internal.example:8741"
log_level = "info"
log_format = "json"
tls_cert_file = "/etc/infraforge/tls/server.crt"
tls_key_file = "/etc/infraforge/tls/server.key"
allowed_networks = "10.20.0.0/24,10.30.5.0/24"
database_busy_timeout = "5s"
shutdown_timeout = "30s"
migration_mode = "manual"
```

Create the service account and protected paths:

```bash
sudo useradd --system \
  --home /var/lib/infraforge \
  --shell /usr/sbin/nologin infraforge
sudo install -d -o infraforge -g infraforge -m 0700 /var/lib/infraforge
sudo install -d -o root -g infraforge -m 0750 /etc/infraforge
sudo install -m 0600 /dev/null /etc/infraforge/infraforge.env
sudo sh -c \
  'printf "INFRAFORGE_MASTER_KEY=%s\n" "$(openssl rand -base64 32)" > /etc/infraforge/infraforge.env'
sudo install -o infraforge -g infraforge -m 0600 \
  /dev/null /var/lib/infraforge/bootstrap-password
sudo sh -c \
  'openssl rand -base64 36 > /var/lib/infraforge/bootstrap-password'
sudo chown infraforge:infraforge /var/lib/infraforge/bootstrap-password
```

Install the binary and configuration, then:

```bash
sudo -u infraforge env $(cat /etc/infraforge/infraforge.env) \
  /usr/local/bin/infraforge migrate up \
  --config /etc/infraforge/config.toml

sudo -u infraforge env $(cat /etc/infraforge/infraforge.env) \
  /usr/local/bin/infraforge admin bootstrap \
  --username admin \
  --password-file /var/lib/infraforge/bootstrap-password \
  --config /etc/infraforge/config.toml
```

Store the password in a password manager and securely remove the temporary
file.

Example systemd unit:

```ini
[Unit]
Description=InfraForge MCP control plane
After=network-online.target
Wants=network-online.target

[Service]
User=infraforge
Group=infraforge
ExecStart=/usr/local/bin/infraforge serve --config /etc/infraforge/config.toml
EnvironmentFile=/etc/infraforge/infraforge.env
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictSUIDSGID=true
ReadWritePaths=/var/lib/infraforge
UMask=0077

[Install]
WantedBy=multi-user.target
```

Production checklist:

- use a dedicated unprivileged OS account;
- keep the data directory mode `0700`;
- use direct TLS or a carefully configured reverse proxy;
- restrict `allowed_networks` and the host firewall;
- never trust forwarded client-IP headers;
- use dedicated least-privilege SSH accounts;
- avoid root and broad passwordless `sudo`;
- create narrowly scoped service tokens;
- create explicit mutation policies;
- verify backups and separately protect the master key;
- review audit events and `outcome_unknown` runs;
- rotate passwords, tokens, SSH credentials, certificates, and webhook secrets.

### Provision a read-only Linux target from Windows

Use the included PowerShell script to prepare the `srv-nginx` target at
`192.168.43.147`:

```powershell
.\scripts\configure-readonly-linux-server.ps1
```

The script interactively requests:

1. server display name, hostname or IP address, and SSH port;
2. the username of an existing SSH account that is either `root` or is
   authorized to use `sudo`;
3. a new monitoring username, defaulting to `infra`;
4. an optional source CIDR from which that account may connect;
5. whether to expose the enabled server through normal MCP discovery;
6. the InfraForge URL and administrator username;
7. the InfraForge administrator password through a masked prompt;
8. the existing account's sudo password through a separate masked prompt,
   but only when the account is not root and `sudo -n true` fails; and
9. the new account password and confirmation through masked
   `SecureString` prompts.

The existing SSH password, if needed, is requested directly by Windows
OpenSSH. The script first detects root access, then tests passwordless sudo
with the harmless command `sudo -n true`. When a sudo password is required,
it is passed through the encrypted SSH input stream to `sudo -S`; it is not
placed in a command-line argument, printed, logged, or written to a normal
temporary file. Sudo authentication is validated with `true` before the
provisioning program receives any input. Sensitive PowerShell values are
disposed or cleared as far as managed runtimes permit.

Confirm the server's SSH host-key fingerprint through an independent trusted
channel before typing `APPROVE`. The script observes fingerprints with
`ssh-keyscan`, but does not use that observation to silently trust a key.
Standard output and standard error are captured independently, so normal
OpenSSH banner lines on stderr do not invalidate keys returned on stdout.
Nonzero scanner exits, comments-only output, malformed records, and genuine
negotiation errors stop the workflow with the captured diagnostic.

Values can be supplied for the non-secret settings:

```powershell
.\scripts\configure-readonly-linux-server.ps1 `
  -ServerAddress 192.168.43.147 `
  -ServerName srv-nginx `
  -AdminUsername admini `
  -ReadOnlyUsername infra `
  -AllowedSourceCIDR 192.168.43.0/24 `
  -InfraForgeURL http://127.0.0.1:8741 `
  -InfraForgeAdminUsername admin
```

The script:

- installs missing `procps`, `iproute2`, and `util-linux` tools using a
  supported distribution package manager;
- creates or updates the local account without granting `sudo`;
- adds the account to `systemd-journal` and `adm` when those groups exist, so
  it can read journal and traditional system logs;
- installs the root-owned `infraforge-readonly-status` command for hostname,
  OS, uptime, load, RAM, CPU, disks, addresses, routes, sockets, and failed
  services;
- applies an account-specific OpenSSH policy that disables TTYs, forwarding,
  tunnels, and user startup files without enabling `PermitUserEnvironment`;
- optionally limits the SSH account to the supplied source CIDR;
- stages and validates the complete SSH configuration with `sshd -t -f`
  before installation, validates the live configuration with `sshd -t`,
  restores the previous files if validation fails, and reloads only after
  validation succeeds;
- reuses an existing monitoring account, preserves its `authorized_keys`,
  removes any obsolete InfraForge sudoers grant, and atomically repairs its
  SSH drop-in when rerun;
- performs a real SSH login and runs `infraforge-readonly-status` as the new
  unprivileged user;
- signs in through `POST /api/auth/login`, keeps the cookie session in memory,
  and sends the returned CSRF token on mutations;
- detects existing records by case-insensitive name or matching host, port,
  and username;
- offers an update using the current revision and `If-Match` instead of
  creating a duplicate;
- sends only the monitoring account password as the encrypted server
  credential and never stores the privileged SSH or sudo password;
- creates new records disabled by default, keeping them out of normal MCP
  discovery unless the operator explicitly enables MCP access; and
- runs the InfraForge health check, displays an unapproved host fingerprint,
  and pins it only after the operator explicitly types `APPROVE`.

The account is operationally read-only for system administration: it has no
`sudo` or service-control permission. Like any normal Linux account, it can
still write to its own home directory and shared temporary directories.
Membership in log-reader groups may expose sensitive application log content,
so use a dedicated account, restrict the source CIDR in production, and avoid
logging secrets on the target server.

No manual dashboard entry is required. If Linux provisioning succeeds but
API registration fails, the script reports the split result and exits with an
error. Rerunning is safe: the Linux resources are repaired in place and the
existing InfraForge record is offered for revision-safe update.

Approve every SSH host key only after independently verifying its fingerprint.
The script does not alter the host firewall because doing that remotely can
lock out the administrator; TCP port 22 (or the selected SSH port) must
already be reachable from the InfraForge host.

Validate the PowerShell and embedded Bash control flow without connecting to
the server:

```powershell
.\scripts\test-configure-readonly-linux-server.ps1
```

## 26. Real Linux integration test

On Windows with Ubuntu WSL:

```powershell
.\scripts\run-wsl-ssh-integration.ps1
```

The script creates an isolated OpenSSH server and tests:

- rejection of an unknown host key;
- explicit key approval and pinning;
- Linux health details;
- exact shell execution;
- structured arguments containing spaces and shell metacharacters;
- cancellation of a long-running command;
- SFTP write/read/list;
- atomic update;
- SHA-256 stale-write rejection;
- cleanup.

Never point this test at production.

Environment-driven test:

```text
INFRAFORGE_TEST_SSH_HOST
INFRAFORGE_TEST_SSH_PORT
INFRAFORGE_TEST_SSH_USER
INFRAFORGE_TEST_SSH_PRIVATE_KEY_FILE
INFRAFORGE_TEST_SSH_KEY_PASSPHRASE
```

Then run:

```bash
go test ./internal/sshx \
  -run '^TestLinuxSSHIntegration$' \
  -count=1 -v
```

## 27. CI

`.github/workflows/ci.yml` contains:

- Windows and Linux `go test ./...`;
- Windows and Linux `go vet ./...`;
- Windows and Linux builds;
- Linux `go test -race ./...`;
- `govulncheck ./...`;
- disposable Linux OpenSSH/SFTP integration.

Still needed:

- authenticated browser automation;
- complete role/group/token/policy UI tests;
- OAuth interoperability tests with real clients;
- alert webhook retry integration;
- release artifact signing and checksums.

## 28. Development history

### Prototype

- Added the embedded dashboard.
- Added SQLite server inventory.
- Added encrypted password/private-key storage.
- Added SSH health, command, read, list, and write operations.
- Added HTTP and STDIO MCP.

### Milestone 1.1: configuration and migrations

- Added deterministic defaults/TOML/environment/CLI precedence.
- Added validation and redacted configuration output.
- Added versioned embedded migrations and checksum drift detection.
- Added prototype database adoption.
- Added mandatory verified migration backups and retention.
- Added migration/status/backup CLI commands.
- Added readiness and graceful shutdown lifecycle.

### Milestone 2 foundations

- Added users, roles, permissions, sessions, service tokens, OAuth tables,
  server groups, policies, approvals, monitors, jobs, runs, alerts, webhooks,
  scheduler leases, and history.
- Added policy-aware MCP tools, resources, and prompts.
- Added durable jobs and monitoring.
- Added target-network restrictions, host-key approval, structured commands,
  attributed audits, revisions, and case-insensitive names.
- Added authenticated and network-restricted metrics.
- Added CI, vulnerability scanning, race tests, and real Linux integration.

### Latest hardening pass

- Fixed a CSS issue that left hidden login fields accessible after login.
- Cleared password, private-key, passphrase, and login fields after use.
- Fixed server-dialog Cancel/Close controls being blocked by form validation.
- Added source-aware login throttling.
- Added stronger production browser headers.
- Unified attributed MCP outcome auditing.
- Raised the minimum Go toolchain to patched Go `1.25.12`.
- Disabled MFA and changed the dashboard to username/password-only login.

## 29. Phase 4 completed development plan

The priorities below were the post-Phase-3 roadmap and are implemented by
Phase 4. Provider-specific cloud secret-manager SDKs, SMTP/additional chat
destinations, and a Playwright browser matrix remain explicit integrations,
not gaps in the secured generic interfaces delivered here.

### Priority 1: finish the administration UI

1. Add navigation and forms for users, tokens, roles, server groups, policies,
   approvals, monitors, jobs, alerts, webhooks, and audit filters.
2. Add password rotation/reset and user disable/enable operations.
3. Add custom-role CRUD and permission assignment.
4. Add server-group CRUD and membership management.
5. Add token rotation and one-time secret presentation.
6. Add cursor pagination to every large collection.
7. Add authenticated browser tests for every management workflow.

### Priority 2: complete policy-aware scheduling

1. Expand groups into immutable target snapshots.
2. Add approved immutable mutating job versions.
3. Bind scheduled approval to version, targets, expiration, and run count.
4. Add canary/batch controls and stop-on-failure behavior.
5. Add job version editing through new immutable versions.
6. Add run detail and encrypted output views.

### Priority 3: finish OAuth interoperability

1. Implement refresh-token grant and rotation.
2. Add OAuth consent UI.
3. Add client revocation and token revocation endpoints.
4. Test Codex, Claude, and other conforming clients.
5. Add authorization-server error and redirect conformance tests.

### Priority 4: operational maturity

1. Add key rotation with registered Go migrations for encrypted data.
2. Add credential profiles and server-to-profile assignment.
3. Add SSH agent, SSH CA, and external secret-manager integrations.
4. Add richer alert destinations.
5. Add signed release archives, SBOMs, and reproducible builds.
6. Add restore drills and upgrade fixtures for every released schema.
7. Split large remaining HTTP, MCP, SSH, and store files into focused packages.

## 30. Phase 3 infrastructure intelligence

InfraForge can manually discover what exists on an enabled stored Linux server without exposing a shell or credentials to the caller. The authenticated **Discover Now** workflow resolves the encrypted server credential internally, requires its pinned SSH host fingerprint, enforces the policy-approved target network, and runs only the fixed read-only Linux discovery operations.

Successful discovery stores canonical system and hardware facts in `server_facts`. Complete service unit-file and currently-installed dpkg enumerations are reconciled into current authoritative inventories. Inventory updates reject stale snapshots, treat identical equal-time snapshots as replay, reject conflicting equal-time snapshots, and commit each scope atomically. A failed or unavailable enumeration never becomes an authoritative empty inventory and therefore cannot remove the last valid baseline.

Migration `0009_discovery_intelligence` adds current inventory baselines/items, bounded discovery run history, and current deterministic infrastructure findings. It does not duplicate metrics, monitoring history, alerts, credentials, or raw SSH output. Phase 2 remains authoritative for live metrics, service runtime inspection, and bounded secret-redacted logs.

Authenticated routes:

- `POST /api/servers/{id}/discover` — explicitly run stored-server read-only discovery (`operations.write` plus server policy authorization).
- `GET /api/servers/{id}/intelligence` — current facts, bounded inventory summary, latest run, and findings (`servers.read`).
- `GET /api/servers/{id}/inventory/services?after=&limit=` — cursor-paginated service unit-file inventory.
- `GET /api/servers/{id}/inventory/packages?after=&limit=` — cursor-paginated installed-package inventory.

The embedded server details UI shows discovery outcome, persisted system/hardware knowledge, searchable and paginated service/package inventories, and evidence-backed recommendations. Persistent log intelligence, vendor-specific AI/model integration, inferred infrastructure relationships, recurring discovery scheduling, and controlled action execution remain later phases behind their existing contracts.

## 30.1 Phase 4 operations and administration

Phase 4 closes the repository roadmap in section 29 without changing the
Phase 3 intelligence boundary. Migration `0010_phase4_operations` is additive
and provides OAuth consent/refresh lifecycle data, reusable credential
profiles, immutable job target snapshots, canary/batch execution controls,
bounded scheduled approvals, run execution identities, alert destination
types, and indexes for cursor-paginated management collections.

The Administration dialog now exposes users, password reset/account state,
service tokens, OAuth clients, custom roles, server groups, credential
profiles, policies, approvals, monitors, immutable jobs and run output, alert
rules/events, alert destinations, and audit history. Every management endpoint
repeats permission checks server-side; UI visibility is not an authorization
boundary. Large collections use numeric cursors and enforced limits.

Group jobs expand to an immutable enabled-server snapshot. Group execution is
read-only. A scheduled mutating version is accepted only for one explicit
server when its approval is valid, unexpired, payload-bound, and has remaining
uses. Canary and later batches are serialized, and `stop_on_failure` cancels
unstarted later batches. Creating a new version never edits historical job
versions or target snapshots.

OAuth supports S256 PKCE, explicit consent, single-use authorization codes,
single-use rotating refresh tokens, revocation, client revocation, registered
redirect validation before consent/redirect, and protected-resource metadata.
Use HTTPS redirect URIs except for loopback-native clients.

Credential profiles can resolve material from the encrypted SQLite vault, an
`INFRAFORGE_SECRET_*` environment reference, a protected absolute file, the
process SSH agent, or an encrypted OpenSSH user certificate/private-key pair.
External sources are resolved only when an assigned server is used and are
never returned by the API. SSH host-key pinning and target CIDR policy remain
mandatory for every authentication source.

Offline key rotation is:

```text
infraforge key rotate --new-key-file C:\protected\replacement.key --data-dir C:\ProgramData\InfraForge
```

Stop InfraForge first. The command refuses pending migrations, creates and
integrity-verifies a database backup, atomically re-encrypts every registered
encrypted column, and retains the backup. Install the replacement key before
the next start and retain the old key until application and restore validation
finish. Never store a production key inside the database or its backup.

Release automation builds deterministic Windows/Linux binaries with SHA-256
checksums, CycloneDX SBOMs, and provenance attestations. It also runs migration
and restore drills. See [Phase 4 operations](docs/phase4-operations.md) for the
API inventory, deployment checklist, credential-source limits, recovery steps,
and remaining deliberate deferrals.

## 30.2 Phase 5 bounded infrastructure reasoning

Phase 5 completes the previously contract-only **Infrastructure Knowledge
Layer** and **AI Reasoning Layer** described in
`docs/infrastructure-intelligence-architecture.md`. It does not implement the
separately documented Controlled Action Execution Layer.

The knowledge assembler creates an ephemeral, server-scoped context from the
authoritative server inventory, current `ServerFact` values, latest bounded
metrics and monitoring state, current alert instances, deterministic discovery
findings, and bounded service/package relationships. Persistent log
intelligence and incident history are reported explicitly as unavailable; a
failed source is never represented as authoritative empty evidence. Facts,
metrics, alerts, and inventories remain in their existing stores.

Reasoning is explicitly requested by an authorized operator through the
**Reasoning** server-details tab, `POST /api/servers/{id}/reasoning`, or the
`server_reason` MCP tool. Read history with
`GET /api/servers/{id}/reasoning?before=&limit=` and one result with
`GET /api/servers/{id}/reasoning/{runID}`. Permissions are `reasoning.read` and
`reasoning.run`; service-token server scopes are repeated server-side.

Configure an OpenAI-compatible chat-completions provider with non-secret TOML,
environment, or CLI settings:

```toml
reasoning_provider = "openai_compatible"
reasoning_endpoint = "https://provider.example/v1/chat/completions"
reasoning_model = "operator-approved-model"
reasoning_timeout = "45s"
reasoning_max_output_bytes = 65536
reasoning_max_concurrency = 2
reasoning_max_tokens = 2048
```

Set the credential only through `INFRAFORGE_REASONING_API_KEY`. It is redacted
by `config show`, never stored in SQLite, never returned through HTTP/MCP/UI,
and never included in audit. Provider endpoints require HTTPS and a public DNS
destination; redirects are disabled so credentials cannot cross origins.
Requests have strict context, response, token, timeout, and concurrency bounds
and no automatic retries.

Provider input contains only the requested server's normalized bounded
evidence. Infrastructure strings are delimited as untrusted data. Provider
output must decode into the structured reasoning model, pass size/list/
confidence validation, and reference only known evidence, resources, and the
requested server. Results are advisory hypotheses and recommendations, never
facts. Optional typed action proposals remain untrusted and cannot execute.
Raw prompts, raw provider responses, hidden chain-of-thought, credentials, and
SSH output are not persisted. Migration `0011_reasoning_intelligence` stores
bounded run status, safe structured results, context digests, and evidence
references. With no provider configured, deterministic InfraForge features
continue normally and reasoning returns `provider_not_configured`.

See [Phase 5 reasoning](docs/phase5-reasoning.md) for the security model,
failure semantics, and data-flow details.

## 30.3 Phase 6 continuous infrastructure knowledge

Phase 6 owns the non-mutating continuous-knowledge pipeline: bounded persistent
operational log evidence, typed observed and inferred infrastructure
relationships stored in SQLite, explicitly enabled recurring discovery,
continuous reconciliation, and bounded use of that evidence by the existing
Phase 5 reasoning workflow. Log evidence is sanitized before persistence,
deduplicated into deterministic time windows, cursor-paginated, and pruned by
age and per-server limits. InfraForge remains an operational-evidence system,
not an unlimited raw-log archive or SIEM.

Observed relationships are deterministically derived from authoritative facts
and complete inventory snapshots. Inferred relationships remain visibly and
semantically separate, require evidence and confidence, and expire unless
refreshed. Failed or partial collection never erases the last authoritative
observed relationship baseline. Graph reads are server-scoped and bounded; no
external graph database or unrestricted traversal is introduced.

Recurring discovery is disabled for every existing server after upgrade. An
operator with `discovery.schedule` must explicitly enable a schedule. The
minimum interval is five minutes, missed runs are coalesced to one run after
restart, same-server overlap is skipped, and global execution is bounded. It
uses the exact verified, pinned-host-key, read-only discovery application path
used by **Discover Now** and never invokes AI automatically.

Phase 6 adds `knowledge.logs.read`, `knowledge.relationships.read`, and
`discovery.schedule` permissions and exposes bounded API, MCP, and embedded UI
surfaces. Runtime controlled remediation, action authorization/execution,
rollback, and autonomous mutation are explicitly Phase 7 and remain inactive.

See [Phase 6 continuous knowledge](docs/phase6-continuous-knowledge.md) and [Phase 7 controlled actions specification](docs/phase7-controlled-actions.md).

## 31. Rules for future contributors and AI agents

When continuing this project:

1. Read this README and `SECURITY.md` before editing.
2. Never put a real password, token, private key, master key, TOTP seed, or
   webhook secret in source, tests, logs, documentation, or tool output.
3. Never modify an already shipped SQL migration. Add a new monotonically
   increasing migration.
4. Back up an existing database before applying pending migrations.
5. Keep SQLite and the single-binary deployment unless the project owner
   explicitly changes that requirement.
6. Keep remote mutation deny-by-default.
7. Perform authorization inside every handler. Tool visibility alone is not
   authorization.
8. Write the operation-start audit event before SSH and fail closed if it
   cannot be recorded.
9. Prefer `server_run` over `server_exec`.
10. Do not automatically retry a mutation when its remote outcome is unknown.
11. Keep credentials encrypted at rest and command output out of normal logs.
12. Preserve existing user data and prototype migration compatibility.
13. Add tests for every security-sensitive change.
14. Run at minimum:

```text
go test ./...
go vet ./...
go test -race ./...       # Linux
govulncheck ./...
```

15. Run the real Linux SSH/SFTP suite when changing SSH, SFTP, policy,
    cancellation, or host-key behavior.
16. Update this README when behavior or completion status changes.

## 32. Troubleshooting

### `no administrator exists`

Run:

```bash
infraforge admin bootstrap \
  --username admin \
  --password-file /protected/password-file \
  --config /path/to/config.toml
```

### Login requires MFA unexpectedly

Stop InfraForge and run:

```bash
infraforge admin disable-mfa \
  --username admin \
  --config /path/to/config.toml
```

### `migration_required`

The configuration uses manual migration mode and pending migrations exist:

```bash
infraforge migrate status --config /path/to/config.toml
infraforge migrate up --config /path/to/config.toml
```

### `host key is unapproved`

Verify the fingerprint through an independent trusted channel, then approve and
pin it. Never approve an unexpected changed key.

### `policy_denied`

No matching allow policy exists, a deny policy matched, or an executable,
argument, path, actor, target, risk, or CIDR constraint failed. Do not work
around this with `server_exec`; fix the narrow policy deliberately.

### `approval_required`

Create an approval request for the exact immutable payload. A different
operator or administrator must approve it.

### `revision_conflict`

Another user or process changed the server. Reload the latest record and
reapply the intended edit.

### `outcome_unknown`

InfraForge lost certainty after starting a mutation. Inspect the remote server
and audit trail manually. Do not blindly rerun the operation.

### Cannot decrypt credentials after restore

The restored database does not match the current master key. Restore the
separately protected key that belongs to that backup.

### Claude or another cloud client cannot reach localhost

`127.0.0.1` is local to the client environment. Deploy InfraForge behind
restricted HTTPS or use a local client such as Codex/Claude Code with a local
HTTP or STDIO connection.

## 33. License and security reporting

See `LICENSE` for licensing and `SECURITY.md` for the security model and
reporting guidance.
