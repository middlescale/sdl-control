ALTER TABLE um_network_instances
    ADD COLUMN IF NOT EXISTS autonomous_punch_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS punch_policy_epoch BIGINT NOT NULL DEFAULT 1 CHECK (punch_policy_epoch >= 1);
