# Phase 9 Bounded Autonomous Remediation & Incident Response Specification

## 1. Purpose

This document provides the authoritative design specification for **Phase 9: Bounded Autonomous Remediation & Incident Response** in InfraForge. It details runtime autonomy modes (`OFF`, `SHADOW`, `ACTIVE`), the Incident Detection & Correlation Engine, the Autonomous Decision Engine with 15 mandatory safety gates, incident deduplication, cooldowns, circuit breakers, Incident Center UI, and safe MCP tools.

---

## 2. Autonomy Modes

Server autonomy is governed by three explicit runtime modes:
1. **`OFF`** (Default): No autonomous action execution or shadow evaluation. Signals are recorded; human workflows remain active.
2. **`SHADOW`**: Incident detection and autonomous policy rules run. Evaluates whether an action WOULD execute, records the decision (`WOULD_EXECUTE`), but performs **ZERO remote SSH mutations**.
3. **`ACTIVE`**: Eligible incidents evaluate policy rules and trigger bounded autonomous execution through the Phase 7 `ActionEngine` when all 15 safety gates pass.

Existing legacy boolean `autonomous_remediation_enabled` maps as: `0 -> OFF`, `1 -> SHADOW` or `ACTIVE` based on explicit mode configuration. All servers default to `OFF`.

---

## 3. Mandatory Autonomous Safety Gates

An active autonomous mutation requires ALL 15 safety gates to pass:
1. `server.autonomy_mode == ACTIVE`
2. Trusted action exists in Action Catalog
3. `action.autonomous_eligible == true`
4. Action policy explicitly permits autonomous mode
5. Target server within policy scope
6. Target service/resource within allowed list
7. Action risk level <= policy autonomous risk ceiling
8. Incident evidence fresh and satisfies deterministic requirements
9. Maintenance window active (if required by policy)
10. Per-server/action cooldown satisfied (default 15 minutes)
11. Hourly rate limit satisfied (default max 3 mutations/hour)
12. One-action incident bound satisfied (incident has 0 previous attempts)
13. Per-server mutation serialization lock available
14. CIDR, DNS, and pinned SSH host-key verification pass
15. Preconditions and pre-execution audit write pass cleanly

---

## 4. Incident Lifecycle & Dedup

- **Incident Model**: `incident_id`, `server_id`, `resource`, `type`, `severity`, `state`, `opened_at`, `updated_at`, `closed_at`, `evidence`, `related_action_ids`.
- **States**: `open`, `investigating`, `action_proposed`, `remediating`, `verifying`, `resolved`, `escalated`, `closed`.
- **Deduplication**: Repeated signals for the same `(server_id, resource, incident_type)` within an active window map to the single open incident rather than spawning duplicates.
- **One-Action Bound**: An incident may attempt at most 1 mutating action automatically. If verification fails, the incident is escalated immediately. Blind retries are forbidden.

---

## 5. Circuit Breaker & Safety Suspension

- If 2 autonomous remediation attempts fail on the same target server within 60 minutes, the runtime suspends autonomous remediation for that server (`autonomy_suspended_until`).
- Suspension is visible to human operators and requires manual human reset. AI cannot reset suspension.

---

## 6. Migration `0015_autonomous_incident_response.sql`

Migration 15 adds tables:
- `incidents`: Incident tracking and status.
- `incident_timeline`: Append-only audit events for incident progression.
- `autonomous_decisions`: Decisions recorded in SHADOW or ACTIVE mode (`decision_code`, `reason`, `would_execute`).
- Adds `autonomy_mode` and `autonomy_suspended_until` columns to `servers`.

---

## 7. AI & MCP Boundaries

- AI models & MCP tools may propose action requests, view incident details, list timelines, and preview dry runs (`action_catalog_list`, `action_preview`, `incident_list`, `incident_get`, `incident_timeline_get`, `autonomy_status_get`).
- AI models & MCP tools MUST NOT approve, reject, execute, modify autonomy mode, edit policy, or bypass maintenance windows.
