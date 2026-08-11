ALTER TABLE servers ADD COLUMN autonomous_remediation_enabled INTEGER NOT NULL DEFAULT 0 CHECK(autonomous_remediation_enabled IN (0,1));

CREATE TABLE action_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id TEXT NOT NULL UNIQUE,
    mode TEXT NOT NULL CHECK(mode IN ('deny','human_approval','policy_autonomous','emergency_autonomous')),
    allowed_actions_json TEXT NOT NULL DEFAULT '[]',
    forbidden_actions_json TEXT NOT NULL DEFAULT '[]',
    allowed_server_ids_json TEXT NOT NULL DEFAULT '[]',
    allowed_environments_json TEXT NOT NULL DEFAULT '[]',
    allowed_resource_types_json TEXT NOT NULL DEFAULT '[]',
    parameter_constraints_json TEXT NOT NULL DEFAULT '[]',
    required_permission TEXT NOT NULL DEFAULT 'actions.execute',
    maximum_risk TEXT NOT NULL CHECK(maximum_risk IN ('low','moderate','medium','high','critical')),
    max_targets INTEGER NOT NULL DEFAULT 1 CHECK(max_targets > 0),
    max_concurrency INTEGER NOT NULL DEFAULT 1 CHECK(max_concurrency > 0),
    max_executions_per_window INTEGER NOT NULL DEFAULT 5 CHECK(max_executions_per_window > 0),
    execution_window_seconds INTEGER NOT NULL DEFAULT 3600 CHECK(execution_window_seconds > 0),
    valid_from TEXT,
    valid_until TEXT,
    max_timeout_seconds INTEGER NOT NULL DEFAULT 120 CHECK(max_timeout_seconds > 0),
    rollback_policy TEXT NOT NULL CHECK(rollback_policy IN ('optional','required','prohibit_if_unavailable')),
    static_rollback_command TEXT NOT NULL DEFAULT '',
    verification_policy_json TEXT NOT NULL DEFAULT '{}',
    safety_rules_json TEXT NOT NULL DEFAULT '[]',
    autonomous_conditions_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_action_policies_mode ON action_policies(mode);

CREATE TABLE action_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    action_type TEXT NOT NULL,
    target_resource TEXT NOT NULL DEFAULT '',
    parameters_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL DEFAULT '',
    evidence_json TEXT NOT NULL DEFAULT '[]',
    confidence REAL NOT NULL DEFAULT 1.0 CHECK(confidence BETWEEN 0.0 AND 1.0),
    risk TEXT NOT NULL CHECK(risk IN ('low','moderate','medium','high','critical')),
    scope_json TEXT NOT NULL DEFAULT '{}',
    preconditions_json TEXT NOT NULL DEFAULT '[]',
    expected_result TEXT NOT NULL DEFAULT '',
    requester_principal_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('submitted','policy_validated','pending_approval','authorized','rejected','expired','precondition_failed','audit_failed','executing','completed','failed','cancelled')),
    requested_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_action_requests_server ON action_requests(server_id, status, id DESC);
CREATE INDEX idx_action_requests_requester ON action_requests(requester_principal_id, id DESC);

CREATE TABLE action_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL REFERENCES action_requests(request_id) ON DELETE CASCADE,
    policy_id TEXT NOT NULL REFERENCES action_policies(policy_id) ON DELETE CASCADE,
    approved INTEGER NOT NULL CHECK(approved IN (0,1)),
    reason TEXT NOT NULL DEFAULT '',
    authority_principal_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('deny','human_approval','policy_autonomous','emergency_autonomous')),
    intent_digest TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    replay_policy TEXT NOT NULL CHECK(replay_policy IN ('one_time','repeatable')),
    decided_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_action_approvals_request ON action_approvals(request_id);
CREATE INDEX idx_action_approvals_digest ON action_approvals(intent_digest);

CREATE TABLE action_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL REFERENCES action_requests(request_id) ON DELETE CASCADE,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    decision_id TEXT NOT NULL REFERENCES action_approvals(decision_id) ON DELETE CASCADE,
    intent_digest TEXT NOT NULL,
    execution_nonce TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','checking_preconditions','audit_persisting','executing','verifying','rollback_executing','succeeded','failed','timed_out','cancelled','outcome_unknown')),
    execution_outcome TEXT CHECK(execution_outcome IS NULL OR execution_outcome IN ('execution_succeeded','execution_failed','execution_timed_out','execution_cancelled')),
    verification_assessment TEXT CHECK(verification_assessment IS NULL OR verification_assessment IN ('resolved','improved','unchanged','worse','verification_failed')),
    rollback_status TEXT CHECK(rollback_status IS NULL OR rollback_status IN ('unavailable','available','attempted_succeeded','attempted_failed','rollback_not_available','rollback_available','rollback_succeeded','rollback_failed')),
    stdout_ciphertext TEXT NOT NULL DEFAULT '',
    stderr_ciphertext TEXT NOT NULL DEFAULT '',
    exit_code INTEGER NOT NULL DEFAULT -1,
    failure_reason TEXT NOT NULL DEFAULT '',
    audit_log_id INTEGER REFERENCES audit_events(id) ON DELETE SET NULL,
    started_at TEXT,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(server_id, intent_digest, execution_nonce)
);
CREATE INDEX idx_action_executions_server ON action_executions(server_id, status, id DESC);
CREATE INDEX idx_action_executions_nonce ON action_executions(execution_nonce);

INSERT OR IGNORE INTO permissions(name,description) VALUES
 ('actions.request','Submit or propose policy-controlled infrastructure action requests'),
 ('actions.approve','Authorize or approve pending infrastructure action requests'),
 ('actions.execute','Trigger execution of authorized infrastructure actions'),
 ('actions.read','Read infrastructure action requests, approvals, and execution audit history');

INSERT OR IGNORE INTO role_permissions(role_id,permission)
 SELECT r.id,p.name FROM roles r CROSS JOIN permissions p
 WHERE r.name='administrator' AND p.name IN ('actions.request','actions.approve','actions.execute','actions.read');

INSERT OR IGNORE INTO role_permissions(role_id,permission)
 SELECT r.id,p.name FROM roles r CROSS JOIN permissions p
 WHERE r.name='operator' AND p.name IN ('actions.request','actions.execute','actions.read');

INSERT OR IGNORE INTO role_permissions(role_id,permission)
 SELECT r.id,p.name FROM roles r CROSS JOIN permissions p
 WHERE r.name IN ('viewer','auditor') AND p.name='actions.read';
