-- Append-only audit events (issue #18). Ordinary statements may add an event but never change or remove one.
-- Existing rows and columns are untouched, so every event written before this migration keeps its exact values.
--
-- The table is rebuilt `WITHOUT ROWID`. A rowid table lets a writer name a rowid, and SQLite's `INSERT OR REPLACE`
-- removes a rowid conflict without firing the DELETE guard, so a fresh ID written at an existing event's rowid would
-- silently replace that event. `WITHOUT ROWID` leaves no rowid to name, and the ID primary key is then the only
-- conflict. Nothing references `audit_events` from another table, and no application code reads a rowid from it,
-- so the rebuild changes nothing a caller can observe except that rowid no longer exists. The copy keeps the
-- columns and values of every existing row exactly. `WITHOUT ROWID` also makes `id` NOT NULL, which a rowid table
-- did not enforce for a TEXT primary key. Every ID the application writes is set, so no application-created row is
-- affected; a database holding a NULL ID (not written by this application) makes the copy fail, and the transaction
-- rolls the whole migration back. Malformed rows that bypass the application are not otherwise preserved or checked.
-- The rebuild runs in one transaction.
--
-- The guards are triggers, so they stop ordinary application and SQL writes. They do not stop whoever
-- administers the database: a database owner can drop or disable a trigger, or edit the file. Retention,
-- archival and corrections are a privileged operator action outside the online API.
--
-- The guards and the page index are created after the copy, so the copy is not checked by them.
-- The BEFORE INSERT duplicate-ID guard fires before conflict resolution, so it refuses an overwrite of an event
-- by ID while a new ID still appends normally.

CREATE TABLE audit_events_rebuilt (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    at TEXT NOT NULL,
    actor_principal_id TEXT,
    action TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    FOREIGN KEY (tenant_id, actor_principal_id) REFERENCES principals (tenant_id, id)
) WITHOUT ROWID;

INSERT INTO audit_events_rebuilt (id, tenant_id, at, actor_principal_id, action, detail_json)
SELECT id, tenant_id, at, actor_principal_id, action, detail_json FROM audit_events;

DROP TABLE audit_events;

ALTER TABLE audit_events_rebuilt RENAME TO audit_events;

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
