# Debian/dpkg Installed Package Inventory Collector

## Exact scope

One item means that a complete trusted dpkg enumeration reported the exact base binary package name and installed binary architecture as currently installed on the trusted server at the collection time. This is current infrastructure inventory, not package history, repository state, update intelligence, vulnerability information, or remediation advice.

The canonical identity is `package:architecture`; both components reject `:`, making the encoding unambiguous. Multiarch installations such as `libc6:amd64` and `libc6:i386` remain separate. Exact version text is approved payload metadata rather than identity, so a version change reconciles as `Updated`. This phase performs no semver, numeric, lexical, upgrade, or downgrade comparison.

## Trusted installed-state boundary

The collector invokes the single closed, argument-free `read_dpkg_installed_packages` operation. It accepts no package, architecture, version, pattern, executable, argument, path, or command input.

A future restricted adapter—not implemented here—must perform one fixed, complete, machine-readable enumeration and enforce dpkg's currently-installed state semantics before reporting `SUCCESS`. Merely returning every dpkg database record is insufficient: residual configuration, unpacked, half-installed, half-configured, trigger, and not-installed states must not be reported as installed inventory.

The collector additionally requires a valid trusted server and producer, one UTC timestamp, nil executor error, non-nil stream, complete bounded read, successful close, valid context, strict parsing, valid fields and identities, valid duplicate semantics, all bounds, and successful snapshot construction before returning `available`.

## Record contract and bounds

Each record is exactly:

```text
PACKAGE_NAME<TAB>ARCHITECTURE<TAB>VERSION
```

Package uses canonical Debian binary-package naming syntax. Architecture is a separate bounded Debian architecture token that begins with an ASCII alphanumeric and continues with ASCII alphanumerics or hyphens; literal `any` wildcard components are rejected. Version is syntax-validated as `[epoch:]upstream_version[-debian_revision]`, using the last hyphen for the optional Debian revision, and is preserved exactly without ordering or normalization. Only the code-controlled `package_name`, `architecture`, and `version` attributes are emitted.

LF, CRLF, and a final line without newline are supported. Only a successful complete zero-byte stream represents authoritative zero packages. Blank lines, headers, summaries, malformed fields, conflicting duplicates, partial reads, close errors, cancellation, or exceeded byte/record/item/aggregate bounds fail closed. Non-success streams are closed but never parsed.

No descriptions, dependencies, scripts, file lists, service relationships, candidate versions, repository origins, signing keys, commands, credentials, or secrets are collected.

## Future boundary

```text
Authorized Server
    -> Credential Resolver
    -> Verified Transport
    -> Restricted Operation Adapter
    -> complete currently-installed dpkg enumeration
    -> dpkg Inventory Collector
    -> inventory.Snapshot
    -> inventory.Reconcile
    -> future transactional persistence
```

No transport, dpkg/apt execution, persistence, scheduling, API, MCP, UI, reasoning, action, or remediation is implemented in this phase.
