# InfraForge security model

InfraForge can reach managed servers with privileged SSH credentials. Treat
the process, database, master key, sessions, service tokens, backup directory,
and policy configuration as production secrets.

## Identity and access

- Bootstrap the first administrator from a protected password file.
- Passwords use versioned Argon2id hashes.
- Local accounts authenticate with username and an Argon2id-protected password.
- Browser sessions last at most 12 hours and expire after 30 idle minutes.
  Cookies are HttpOnly, SameSite=Strict, and Secure in production. State
  changes require CSRF tokens.
- Five failed logins lock the account for 15 minutes.
- Service tokens are stored as SHA-256 hashes and should be restricted by
  permission, server, source CIDR, expiration, and concurrency.
- OAuth clients use authorization code with PKCE S256. Interactive grants are
  limited to the approving user's permissions.
- Revoke credentials promptly. Legacy environment MCP tokens expire 30 days
  after import.

## Remote-operation safety

- Mutation is deny-by-default. Use narrow allow policies.
- Constrain executable, arguments, path prefix, target server, and destination
  CIDR. `server_run` is safer than a shell command.
- A requester cannot approve their own operation. Approval is bound to an
  immutable payload digest, target, risk, expiration, and run count.
- Destructive work requires per-run approval.
- `server_exec` is administrator-only break glass and requires justification
  and approval.
- An audit-start write must succeed before SSH begins.
- DNS is resolved and checked against destination policy before dialing.
- Unknown SSH host keys are rejected until a human explicitly approves the
  observed fingerprint. Changed keys are always rejected.
- A lost worker during mutation produces `outcome_unknown`; it is never
  automatically retried.

## Secrets and logging

SSH passwords, private keys, key passphrases, webhook secrets, and
retained job output are encrypted with AES-GCM under the InfraForge master key.
The database does not contain the plaintext master key.

Development may generate `master.key` inside the data directory. Production
requires `INFRAFORGE_MASTER_KEY` from a protected environment file or secret
manager. Keep an independent recovery copy.

The structured logging wrapper redacts sensitive keys, Bearer credentials,
secret assignments in free text, and PEM private-key blocks. Request bodies,
remote file contents, command arguments, and command output must never be
added to logs. Redaction is a last defense, not permission to log secrets.

## Network and deployment

- Use production mode for shared deployments.
- Use HTTPS and Secure cookies. Non-loopback listeners require configured TLS.
- Restrict `allowed_networks` and the OS firewall. InfraForge uses the TCP peer
  address and does not trust forwarded client-IP headers.
- Keep `/metrics` authenticated, permission-protected, and network-restricted.
- Run as an unprivileged OS account with a `0700` data directory, systemd
  hardening, and full-disk encryption.
- Use dedicated least-privilege SSH accounts. Avoid root and broad `sudo`.

## Backups and recovery

Online and automatic snapshots checkpoint WAL, use SQLite `VACUUM INTO`, run
`PRAGMA integrity_check`, compute SHA-256, and write a versioned manifest.
Backups do not copy the production master key.

Verify before restore:

```bash
infraforge backup verify --file /secure/backup.db --config /etc/infraforge/config.toml
```

Restore requires InfraForge to be stopped and an exclusive SQLite lock. The
previous database is retained for recovery. Test restore procedures regularly
on an isolated machine.

## Reporting

Do not include real tokens, credentials, private keys, master keys, IP
addresses, database snapshots, or retained command output in public reports.
Use a disposable test server and sanitized logs.
