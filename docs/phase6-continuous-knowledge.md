# Phase 6 continuous infrastructure knowledge

Phase 6 implements the read-only path from manual or recurring discovery to
authoritative facts and inventories, sanitized persistent log evidence,
reconciled observed/inferred relationships, the bounded knowledge read model,
and explicitly requested Phase 5 reasoning. Existing facts, inventory,
monitoring, alerts, and reasoning stores remain authoritative; Phase 6 does not
copy them into a second source of truth.

Log intelligence stores normalized evidence, not raw journal archives. Values
are sanitized before storage, representative text is bounded, equivalent events
within a deterministic window share a signature and occurrence count, and age,
per-server, query, and pruning limits prevent unbounded growth. Authentication
logs and credential material remain forbidden.

Operational log evidence becomes stale after 24 hours and is retained for 30
days. Observed relationship evidence becomes stale after 48 hours unless a
successful authoritative refresh reconfirms it; inferred evidence uses its
explicit expiry timestamp.

Relationships use typed server-scoped endpoints and stable identities.
`observed` edges come only from deterministic authoritative discovery evidence.
`inferred` edges require an explicit method, evidence references, confidence,
and expiry. A partial or failed refresh preserves the previous authoritative
baseline; only a successful scope refresh may mark absent observed edges
removed. Reads never perform unbounded recursive traversal.

Recurring discovery is opt-in, has a five-minute minimum interval, shares the
Phase 4 scheduler lease/loop, coalesces missed runs, skips same-server overlap,
and uses the production `discoveryapp.Service`. It adds no sudo, PTY, arbitrary
shell, write operation, automatic reasoning call, or remote mutation.

Runtime controlled remediation, policy-to-executor wiring, automatic action
execution, rollback execution, and autonomous infrastructure mutation belong to
Phase 7. Phase 6 does not activate the existing action contracts.

## Operator surfaces and bounds

- `GET /api/servers/{id}/log-intelligence?after=&limit=` reads at most 100
  normalized evidence records; `POST .../refresh` acquires at most 200 entries
  from the preceding hour with the existing 20-second journal boundary.
- `GET /api/servers/{id}/relationships?after=&limit=` reads at most 200 current
  typed edges without recursive traversal.
- `GET|PUT /api/servers/{id}/discovery-schedule` reads or changes the opt-in
  schedule using optimistic revisions. Intervals are 300 through 2,592,000
  seconds and global scheduled discovery concurrency is two.
- MCP read tools are `server_log_evidence`, `server_relationships`, and
  `discovery_schedule_get`. They repeat permission and server-scope checks.
- The existing server details dialog exposes Log intelligence, Relationships,
  and Discovery schedule tabs. Observed and inferred evidence remain labeled.

Permissions are `knowledge.logs.read`, `knowledge.relationships.read`, and
`discovery.schedule`. Schedule changes, scheduled runs, and explicit persistent
log refreshes write bounded audits. Recurring discovery is disabled after
upgrade because no schedule rows are created automatically.
