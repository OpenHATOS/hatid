-- Append-only audit events (issue #18). Ordinary statements may add an event but never change, remove or
-- truncate one. Existing rows and columns are untouched, so every event written before this migration keeps its
-- exact values.
--
-- The guards are triggers, so they stop ordinary application and SQL writes. They do not stop whoever
-- administers the database: a table owner can disable a trigger, and a superuser can drop one. Retention,
-- archival and corrections are a privileged operator action outside the online API.
--
-- Row triggers do not see TRUNCATE, so it has its own statement-level guard. `INSERT ... ON CONFLICT DO UPDATE`
-- fires the UPDATE guard, so an overwrite of an existing event is refused as well.

CREATE FUNCTION audit_events_refuse_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only: % is refused', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE TRIGGER audit_events_no_update_or_delete
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW
EXECUTE FUNCTION audit_events_refuse_change();

CREATE TRIGGER audit_events_no_truncate
BEFORE TRUNCATE ON audit_events
FOR EACH STATEMENT
EXECUTE FUNCTION audit_events_refuse_change();

-- Chronological pages within one tenant (tenant, time, then ID as the tie-breaker). No earlier migration indexes
-- audit_events, so this is the only audit index. The ID primary key serves lookups by ID.
CREATE INDEX idx_audit_events_tenant_at_id ON audit_events (tenant_id, at, id);
