# Phase 8 Operational Control, Action Management & Incident Operations Specification

## 1. Purpose

This document provides the authoritative architecture and design specification for **Phase 8: Operational Control, Action Management & Incident Operations** in InfraForge. It establishes the Action Catalog, risk classification model, Action Preview/Dry-run engine, Maintenance Windows, explicit human action rejection lifecycle, Incident & Timeline domain foundations, Action Center UI, and operational observability required to manage Linux server infrastructure safely and reproducibly.

---

## 2. Trusted Action Catalog

Package `internal/actions` maintains a centralized server-side Action Catalog (`Catalog`). Every action request must reference a trusted catalog action type. Dynamic client-supplied executable strings are prohibited.

### 2.1 Action Catalog Surface

1. **Read-Only / Diagnostic Actions**:
   - `service_status`: Returns current systemd active state (`active`, `inactive`, `failed`). Risk: `READ_ONLY`. Autonomous: Eligible.
   - `collect_diagnostics`: Collects bounded diagnostic facts (service status, system uptime, memory, disk, journal error logs). Risk: `READ_ONLY`. Autonomous: Eligible.

2. **Mutating Actions**:
   - `restart_service`: Restarts systemd service (`/bin/systemctl restart <service>`). Risk: `MEDIUM`. Autonomous: Eligible (when permitted by policy).
   - `start_service`: Starts systemd service (`/bin/systemctl start <service>`). Risk: `MEDIUM`. Autonomous: Eligible (when permitted by policy).
   - `stop_service`: Stops systemd service (`/bin/systemctl stop <service>`). Risk: `HIGH`. Autonomous: NEVER (Human controlled only).
   - `reload_service`: Reloads systemd configuration (`/bin/systemctl reload <service>`). Risk: `LOW`. Autonomous: Eligible (when permitted by policy).
   - `enable_service`: Enables systemd autostart (`/bin/systemctl enable <service>`). Risk: `MEDIUM`. Autonomous: Human controlled by default.
   - `disable_service`: Disables systemd autostart (`/bin/systemctl disable <service>`). Risk: `HIGH`. Autonomous: NEVER (Human controlled only).

---

## 3. Service Name Hardening & Validation

All service action parameters pass through `actions.ValidateServiceName(name)`:
- Strictly matches regex `^[a-zA-Z0-9_.-]+$`
- Maximum length: 64 characters
- Rejects leading `-` or `.`
- Shell wrappers (`sh -c`, `bash -c`) are prohibited. Executables are called with discrete argument vectors over pinned SSH.

---

## 4. Action Preview / Dry-Run Engine

The `PreviewEngine` computes execution preconditions and policy evaluation without performing remote SSH mutations:
- Returns target server ID, normalized parameters, risk level, required permissions, approval requirement, maintenance window status, cooldown status, and expected verification strategy.
- Rejects invalid parameters or unauthorized scopes before execution.

---

## 5. Maintenance Windows

Maintenance Windows define scheduled periods for high-risk or autonomous operations:
- Fields: `window_id`, `server_id`, `name`, `cron_schedule` / `start_time`, `end_time`, `timezone`, `enabled`.
- Policy enforcement: High-risk mutations require an active maintenance window unless an emergency policy override applies.

---

## 6. Human Action Rejection Lifecycle

Operators with permission `actions.approve` can reject pending action requests:
- Route: `POST /api/actions/{id}/reject`
- Transitions request status from `submitted` to `rejected`.
- Records canonical actor identity, rejection reason, timestamp, and audit event.
- Prevents subsequent execution of rejected action requests.

---

## 7. Migration `0014_operational_control.sql`

Migration 14 adds SQLite tables:
- `action_catalog_entries`: Pre-seeded typed catalog definitions.
- `maintenance_windows`: Schedule definitions for servers and policies.
- `action_previews`: Audit log for generated dry-run previews.
- Adds `rejection_reason` and `rejected_by` columns to `action_requests`.

---

## 8. Operational Observability

Exposes metrics and audit events for action requests, approvals, rejections, executions, verifications, maintenance checks, and preview generations.
