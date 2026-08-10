CREATE TABLE persistent_log_evidence (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
 source TEXT NOT NULL CHECK(source IN ('system','application')),
 service TEXT NOT NULL DEFAULT '', signature TEXT NOT NULL,
 window_start TEXT NOT NULL, first_observed TEXT NOT NULL, last_observed TEXT NOT NULL,
 occurrence_count INTEGER NOT NULL CHECK(occurrence_count > 0),
 severity TEXT NOT NULL CHECK(severity IN ('info','warn','error','critical')),
 message TEXT NOT NULL CHECK(length(message) BETWEEN 1 AND 2048),
 provenance TEXT NOT NULL CHECK(length(provenance) BETWEEN 1 AND 128),
 collected_at TEXT NOT NULL, truncated INTEGER NOT NULL DEFAULT 0 CHECK(truncated IN (0,1)),
 state TEXT NOT NULL CHECK(state IN ('current','stale')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(server_id,source,service,signature,window_start)
);
CREATE INDEX idx_log_evidence_server ON persistent_log_evidence(server_id,id DESC);
CREATE INDEX idx_log_evidence_retention ON persistent_log_evidence(last_observed,id);

CREATE TABLE infrastructure_relationships (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
 stable_key TEXT NOT NULL, class TEXT NOT NULL CHECK(class IN ('observed','inferred')),
 source_kind TEXT NOT NULL, source_identifier TEXT NOT NULL, relationship_type TEXT NOT NULL,
 target_kind TEXT NOT NULL, target_identifier TEXT NOT NULL,
 producer TEXT NOT NULL, provenance TEXT NOT NULL, evidence_json TEXT NOT NULL DEFAULT '[]',
 reasoning_run_id INTEGER REFERENCES reasoning_runs(id) ON DELETE SET NULL,
 confidence REAL, observed_at TEXT NOT NULL, expires_at TEXT,
 state TEXT NOT NULL CHECK(state IN ('current','stale','removed','expired')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(server_id,stable_key),
 CHECK((class='observed' AND confidence IS NULL AND reasoning_run_id IS NULL AND expires_at IS NULL)
    OR (class='inferred' AND confidence BETWEEN 0 AND 1 AND expires_at IS NOT NULL))
);
CREATE INDEX idx_relationships_server ON infrastructure_relationships(server_id,state,class,id);
CREATE INDEX idx_relationships_target ON infrastructure_relationships(server_id,target_kind,target_identifier,id);

CREATE TABLE discovery_schedules (
 server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
 enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
 interval_seconds INTEGER NOT NULL DEFAULT 3600 CHECK(interval_seconds BETWEEN 300 AND 2592000),
 last_attempted_at TEXT, last_successful_at TEXT, next_run_at TEXT,
 state TEXT NOT NULL DEFAULT 'disabled' CHECK(state IN ('disabled','scheduled','running','failed')),
 failure_code TEXT NOT NULL DEFAULT '', revision INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 CHECK((enabled=0 AND next_run_at IS NULL) OR enabled=1)
);
CREATE INDEX idx_discovery_schedules_due ON discovery_schedules(enabled,next_run_at,server_id);

INSERT OR IGNORE INTO permissions(name,description) VALUES
 ('knowledge.logs.read','Read bounded persistent operational log evidence'),
 ('knowledge.relationships.read','Read bounded infrastructure relationships'),
 ('discovery.schedule','Manage recurring read-only discovery schedules');
INSERT OR IGNORE INTO role_permissions(role_id,permission)
 SELECT r.id,p.name FROM roles r CROSS JOIN permissions p
 WHERE r.name='administrator' AND p.name IN ('knowledge.logs.read','knowledge.relationships.read','discovery.schedule');
INSERT OR IGNORE INTO role_permissions(role_id,permission)
 SELECT r.id,p.name FROM roles r CROSS JOIN permissions p
 WHERE r.name IN ('operator','viewer','auditor') AND p.name IN ('knowledge.logs.read','knowledge.relationships.read');
