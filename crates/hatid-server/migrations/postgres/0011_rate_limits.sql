-- Durable authentication rate limits (issue #17). One row per (tenant, scope, bucket) holds the
-- current fixed window's end and how many attempts it has charged. A row whose window has ended is
-- reset by the next charge and removed by bounded cleanup, which the tenant and window index serves.
CREATE TABLE rate_limits (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    scope TEXT NOT NULL,
    bucket TEXT NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    count BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, scope, bucket)
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_tenant_window
    ON rate_limits (tenant_id, window_end);
