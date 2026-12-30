ALTER TABLE um_gateway_authorizations
    ADD COLUMN IF NOT EXISTS channels JSONB NOT NULL DEFAULT '[]'::jsonb;
