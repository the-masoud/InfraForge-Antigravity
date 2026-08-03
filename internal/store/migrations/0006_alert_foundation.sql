CREATE TABLE alert_rule_definitions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE,
	target_type TEXT NOT NULL DEFAULT 'server' CHECK(target_type IN ('server')),
	server_id INTEGER NOT NULL,
	metric TEXT NOT NULL CHECK(metric IN (
		'cpu_usage_percent',
		'memory_usage_percent',
		'disk_usage_percent',
		'load_1m',
		'ssh_latency_ms',
		'failed_service_count',
		'server_offline',
		'no_monitoring_data'
	)),
	operator TEXT CHECK(operator IS NULL OR operator IN (
		'greater_than',
		'greater_than_or_equal',
		'less_than',
		'less_than_or_equal',
		'equal'
	)),
	threshold REAL,
	recovery_threshold REAL,
	duration_seconds INTEGER NOT NULL DEFAULT 0 CHECK(duration_seconds BETWEEN 0 AND 2592000),
	recovery_duration_seconds INTEGER NOT NULL DEFAULT 0 CHECK(recovery_duration_seconds BETWEEN 0 AND 2592000),
	severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'critical')),
	enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revision INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 1),
	UNIQUE(id, server_id),
	CHECK(
		(metric IN ('server_offline', 'no_monitoring_data') AND operator IS NULL AND threshold IS NULL AND recovery_threshold IS NULL)
		OR
		(metric NOT IN ('server_offline', 'no_monitoring_data') AND operator IS NOT NULL AND threshold IS NOT NULL)
	),
	CHECK(operator != 'equal' OR recovery_threshold IS NULL),
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_alert_rule_definitions_server_name
	ON alert_rule_definitions(server_id, name COLLATE NOCASE);
CREATE INDEX idx_alert_rule_definitions_server_enabled
	ON alert_rule_definitions(server_id, enabled, id);
CREATE INDEX idx_alert_rule_definitions_metric_enabled
	ON alert_rule_definitions(metric, enabled, id);

CREATE TABLE alert_instances (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	rule_id INTEGER NOT NULL,
	server_id INTEGER NOT NULL,
	state TEXT NOT NULL DEFAULT 'OK' CHECK(state IN ('OK', 'PENDING', 'FIRING', 'RESOLVED')),
	first_breach_at TEXT,
	firing_at TEXT,
	recovery_started_at TEXT,
	resolved_at TEXT,
	last_evaluated_sample_id INTEGER,
	last_evaluated_at TEXT,
	last_observed_value REAL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revision INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 1),
	UNIQUE(rule_id, server_id),
	CHECK(state != 'PENDING' OR first_breach_at IS NOT NULL),
	CHECK(state != 'FIRING' OR firing_at IS NOT NULL),
	CHECK(state != 'RESOLVED' OR resolved_at IS NOT NULL),
	CHECK(last_evaluated_sample_id IS NULL OR last_evaluated_at IS NOT NULL),
	FOREIGN KEY(rule_id, server_id) REFERENCES alert_rule_definitions(id, server_id) ON DELETE CASCADE,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE,
	FOREIGN KEY(last_evaluated_sample_id) REFERENCES metrics_samples(id) ON DELETE SET NULL
);
CREATE INDEX idx_alert_instances_server_state
	ON alert_instances(server_id, state, id);
CREATE INDEX idx_alert_instances_rule_state
	ON alert_instances(rule_id, state, id);

CREATE TABLE alert_transition_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_key TEXT NOT NULL UNIQUE,
	instance_id INTEGER,
	rule_id INTEGER,
	server_id INTEGER,
	event_type TEXT NOT NULL CHECK(event_type IN ('PENDING_STARTED', 'PENDING_CLEARED', 'FIRING_STARTED', 'RESOLVED')),
	from_state TEXT NOT NULL CHECK(from_state IN ('OK', 'PENDING', 'FIRING', 'RESOLVED')),
	to_state TEXT NOT NULL CHECK(to_state IN ('OK', 'PENDING', 'FIRING', 'RESOLVED')),
	sample_id INTEGER,
	observed_value REAL,
	rule_revision INTEGER NOT NULL CHECK(rule_revision >= 1),
	metric TEXT NOT NULL CHECK(metric IN (
		'cpu_usage_percent',
		'memory_usage_percent',
		'disk_usage_percent',
		'load_1m',
		'ssh_latency_ms',
		'failed_service_count',
		'server_offline',
		'no_monitoring_data'
	)),
	operator TEXT CHECK(operator IS NULL OR operator IN (
		'greater_than',
		'greater_than_or_equal',
		'less_than',
		'less_than_or_equal',
		'equal'
	)),
	threshold REAL,
	recovery_threshold REAL,
	duration_seconds INTEGER NOT NULL CHECK(duration_seconds BETWEEN 0 AND 2592000),
	recovery_duration_seconds INTEGER NOT NULL CHECK(recovery_duration_seconds BETWEEN 0 AND 2592000),
	severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'critical')),
	summary TEXT NOT NULL DEFAULT '',
	correlation_id TEXT NOT NULL DEFAULT '',
	actor_type TEXT NOT NULL DEFAULT 'system',
	actor_id INTEGER,
	occurred_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	CHECK(
		(metric IN ('server_offline', 'no_monitoring_data') AND operator IS NULL AND threshold IS NULL AND recovery_threshold IS NULL)
		OR
		(metric NOT IN ('server_offline', 'no_monitoring_data') AND operator IS NOT NULL AND threshold IS NOT NULL)
	),
	CHECK(operator != 'equal' OR recovery_threshold IS NULL),
	CHECK(
		(event_type = 'PENDING_STARTED' AND from_state IN ('OK', 'RESOLVED') AND to_state = 'PENDING')
		OR (event_type = 'PENDING_CLEARED' AND from_state = 'PENDING' AND to_state = 'OK')
		OR (event_type = 'FIRING_STARTED' AND from_state = 'PENDING' AND to_state = 'FIRING')
		OR (event_type = 'FIRING_STARTED' AND from_state = 'OK' AND to_state = 'FIRING' AND duration_seconds = 0)
		OR (event_type = 'RESOLVED' AND from_state = 'FIRING' AND to_state = 'RESOLVED')
	),
	FOREIGN KEY(instance_id) REFERENCES alert_instances(id) ON DELETE SET NULL,
	FOREIGN KEY(rule_id) REFERENCES alert_rule_definitions(id) ON DELETE SET NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE SET NULL,
	FOREIGN KEY(sample_id) REFERENCES metrics_samples(id) ON DELETE SET NULL
);
CREATE INDEX idx_alert_transition_events_server_time
	ON alert_transition_events(server_id, occurred_at DESC, id DESC);
CREATE INDEX idx_alert_transition_events_rule_time
	ON alert_transition_events(rule_id, occurred_at DESC, id DESC);
CREATE INDEX idx_alert_transition_events_instance_time
	ON alert_transition_events(instance_id, occurred_at DESC, id DESC);

-- Event content and rule snapshots never change after insertion. Relationship
-- columns are handled separately so ON DELETE SET NULL remains possible.
CREATE TRIGGER trg_alert_transition_events_immutable
BEFORE UPDATE OF id, event_key, event_type, from_state, to_state, observed_value,
	rule_revision, metric, operator, threshold, recovery_threshold, duration_seconds,
	recovery_duration_seconds, severity, summary, correlation_id, actor_type, actor_id,
	occurred_at, created_at
ON alert_transition_events
BEGIN
	SELECT RAISE(ABORT, 'alert transition events are immutable');
END;

-- SQLite cannot distinguish an ON DELETE SET NULL update from direct SQL that
-- clears the same relationship. The schema guarantee is therefore clear-only:
-- references may remain unchanged or move from non-NULL to NULL, but they can
-- never be reassigned or restored. InfraForge's store exposes no relationship
-- editing or clearing operation, and clearing does not alter historical meaning
-- because all event content and the evaluated rule snapshot remain immutable.
CREATE TRIGGER trg_alert_transition_events_relationships
BEFORE UPDATE OF instance_id, rule_id, server_id, sample_id
ON alert_transition_events
WHEN NOT (
	(NEW.instance_id IS OLD.instance_id OR (OLD.instance_id IS NOT NULL AND NEW.instance_id IS NULL))
	AND (NEW.rule_id IS OLD.rule_id OR (OLD.rule_id IS NOT NULL AND NEW.rule_id IS NULL))
	AND (NEW.server_id IS OLD.server_id OR (OLD.server_id IS NOT NULL AND NEW.server_id IS NULL))
	AND (NEW.sample_id IS OLD.sample_id OR (OLD.sample_id IS NOT NULL AND NEW.sample_id IS NULL))
)
BEGIN
	SELECT RAISE(ABORT, 'alert transition event relationships may only be cleared');
END;

CREATE TRIGGER trg_alert_transition_events_no_delete
BEFORE DELETE ON alert_transition_events
BEGIN
	SELECT RAISE(ABORT, 'alert transition events are immutable');
END;
