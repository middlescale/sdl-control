ALTER TABLE um_network_instances
    ADD COLUMN IF NOT EXISTS ondemand_control_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS sync_policy_epoch BIGINT NOT NULL DEFAULT 1 CHECK (sync_policy_epoch >= 1),
    ADD COLUMN IF NOT EXISTS manifest_ttl_seconds BIGINT NOT NULL DEFAULT 604800 CHECK (manifest_ttl_seconds > 0),
    ADD COLUMN IF NOT EXISTS control_sync_min_secs BIGINT NOT NULL DEFAULT 21600 CHECK (control_sync_min_secs > 0),
    ADD COLUMN IF NOT EXISTS control_sync_max_secs BIGINT NOT NULL DEFAULT 43200 CHECK (control_sync_max_secs >= control_sync_min_secs);

ALTER TABLE um_network_members
    ADD COLUMN IF NOT EXISTS last_capabilities TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_checkin_at TIMESTAMPTZ;
