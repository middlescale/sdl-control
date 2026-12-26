ALTER TABLE um_network_instances
    ADD COLUMN IF NOT EXISTS retirement_mode TEXT NOT NULL DEFAULT 'compatible'
        CHECK (retirement_mode IN ('compatible', 'require_modern', 'modern_only')),
    ADD COLUMN IF NOT EXISTS retirement_mode_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS created_in_modern_only BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS um_legacy_audit_runs (
    run_id UUID PRIMARY KEY,
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    started_at TIMESTAMPTZ NOT NULL,
    last_flushed_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    clean_shutdown BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS um_legacy_audit_runs_issuer_started
    ON um_legacy_audit_runs (issuer, started_at DESC);

CREATE TABLE IF NOT EXISTS um_legacy_audit_gaps (
    id BIGSERIAL PRIMARY KEY,
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    scope TEXT NOT NULL CHECK (scope <> ''),
    gap_start TIMESTAMPTZ NOT NULL,
    gap_end TIMESTAMPTZ NOT NULL,
    reason TEXT NOT NULL CHECK (reason <> '')
);

CREATE INDEX IF NOT EXISTS um_legacy_audit_gaps_issuer_end
    ON um_legacy_audit_gaps (issuer, gap_end DESC);

CREATE TABLE IF NOT EXISTS um_legacy_usage_buckets (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    bucket_hour TIMESTAMPTZ NOT NULL,
    network_key TEXT NOT NULL,
    metric_kind TEXT NOT NULL CHECK (metric_kind <> ''),
    disposition TEXT NOT NULL CHECK (disposition IN ('used', 'observed', 'rejected')),
    count BIGINT NOT NULL DEFAULT 0 CHECK (count >= 0),
    last_seen_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, bucket_hour, network_key, metric_kind, disposition)
);

CREATE INDEX IF NOT EXISTS um_legacy_usage_buckets_issuer_seen
    ON um_legacy_usage_buckets (issuer, disposition, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS um_gateway_legacy_telemetry (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    gateway_id TEXT NOT NULL CHECK (gateway_id <> ''),
    gateway_run_id TEXT NOT NULL DEFAULT '',
    last_accepted_total BIGINT NOT NULL DEFAULT 0 CHECK (last_accepted_total >= 0),
    last_rejected_total BIGINT NOT NULL DEFAULT 0 CHECK (last_rejected_total >= 0),
    legacy_scope_active_sessions INTEGER NOT NULL DEFAULT 0 CHECK (legacy_scope_active_sessions >= 0),
    clean_shutdown BOOLEAN NOT NULL DEFAULT FALSE,
    last_reported_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, gateway_id)
);

CREATE TABLE IF NOT EXISTS um_legacy_global_gate_state (
    issuer TEXT PRIMARY KEY CHECK (issuer <> ''),
    all_strict_gates_active BOOLEAN NOT NULL DEFAULT FALSE,
    strict_gates_activated_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
