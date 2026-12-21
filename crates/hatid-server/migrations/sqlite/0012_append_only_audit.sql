-- Append-only audit events (issue #18). Ordinary statements may add an event but never change or remove one.
-- Existing rows and columns are untouched, so every event written before this migration keeps its exact values.
--
-- The guards are triggers, so they stop ordinary application and SQL writes. They do not stop whoever
-- administers the database: a database owner can drop or disable a trigger, or edit the file. Retention,
-- archival and corrections are a privileged operator action outside the online API.
--
-- The duplicate-ID guard is needed because SQLite `INSERT OR REPLACE` (and upsert overwrite) deletes the existing
-- row without firing the DELETE trigger unless recursive triggers are enabled. The BEFORE INSERT trigger fires
-- before conflict resolution, so it refuses an overwrite while a new ID still appends normally.

CREATE TRIGGER audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: updates are refused');
END;

CREATE TRIGGER audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: deletes are refused');
END;

CREATE TRIGGER audit_events_no_overwrite
BEFORE INSERT ON audit_events
WHEN EXISTS (SELECT 1 FROM audit_events WHERE id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: an existing event cannot be replaced');
END;

-- Chronological pages within one tenant (tenant, time, then ID as the tie-breaker). No earlier migration indexes
-- audit_events, so this is the only audit index. The ID primary key serves lookups by ID.
CREATE INDEX idx_audit_events_tenant_at_id ON audit_events (tenant_id, at, id);
