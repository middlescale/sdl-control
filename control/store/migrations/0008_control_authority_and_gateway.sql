ALTER TABLE um_network_instances
    ADD COLUMN IF NOT EXISTS authority_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS legacy_tickets_allowed BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS authority_enabled_at TIMESTAMPTZ;

CREATE TABLE um_gateway_authorizations (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    gateway_id TEXT NOT NULL CHECK (gateway_id <> ''),
    endpoint TEXT NOT NULL CHECK (endpoint <> ''),
    gateway_pub_key BYTEA CHECK (gateway_pub_key IS NULL OR octet_length(gateway_pub_key) = 32),
    udp_public_key BYTEA CHECK (udp_public_key IS NULL OR octet_length(udp_public_key) = 32),
    udp_key_id TEXT NOT NULL DEFAULT '',
    capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    auth_seq NUMERIC NOT NULL DEFAULT 0 CHECK (auth_seq = trunc(auth_seq) AND auth_seq BETWEEN 0 AND 18446744073709551615),
    signed_gateway_auth BYTEA,
    approved BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (issuer, gateway_id)
);

CREATE TABLE um_revocations (
    revocation_seq BIGSERIAL PRIMARY KEY,
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    network_instance_id UUID,
    kind SMALLINT NOT NULL CHECK (kind BETWEEN 1 AND 4),
    device_id TEXT NOT NULL DEFAULT '',
    device_pub_key BYTEA CHECK (device_pub_key IS NULL OR octet_length(device_pub_key) = 32),
    virtual_ip INET CHECK (virtual_ip IS NULL OR (family(virtual_ip) = 4 AND masklen(virtual_ip) = 32)),
    min_binding_revision NUMERIC NOT NULL DEFAULT 0 CHECK (min_binding_revision = trunc(min_binding_revision) AND min_binding_revision BETWEEN 0 AND 18446744073709551615),
    gateway_id TEXT NOT NULL DEFAULT '',
    effective_until TIMESTAMPTZ NOT NULL,
    signed_record BYTEA NOT NULL CHECK (octet_length(signed_record) > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX um_revocations_issuer_seq
    ON um_revocations (issuer, revocation_seq);

CREATE INDEX um_revocations_issuer_instance_seq
    ON um_revocations (issuer, network_instance_id, revocation_seq);

CREATE INDEX um_revocations_issuer_effective
    ON um_revocations (issuer, effective_until);

CREATE TABLE um_revocation_retention (
    issuer TEXT PRIMARY KEY CHECK (issuer <> ''),
    min_retained_seq BIGINT NOT NULL DEFAULT 1 CHECK (min_retained_seq >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE um_gateway_revocation_cursors (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    gateway_id TEXT NOT NULL CHECK (gateway_id <> ''),
    acked_revocation_seq BIGINT NOT NULL DEFAULT 0 CHECK (acked_revocation_seq >= 0),
    acked_baseline_seq BIGINT NOT NULL DEFAULT 0 CHECK (acked_baseline_seq >= 0),
    instance_cursors JSONB NOT NULL DEFAULT '{}'::jsonb,
    acked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (issuer, gateway_id)
);

CREATE TABLE um_vip_rebind_operations (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    network_instance_id UUID NOT NULL,
    virtual_ip INET NOT NULL CHECK (family(virtual_ip) = 4 AND masklen(virtual_ip) = 32),
    target_binding_revision NUMERIC NOT NULL CHECK (target_binding_revision = trunc(target_binding_revision) AND target_binding_revision BETWEEN 1 AND 18446744073709551615),
    old_device_id TEXT NOT NULL CHECK (old_device_id <> ''),
    old_device_pub_key BYTEA NOT NULL CHECK (octet_length(old_device_pub_key) = 32),
    new_device_id TEXT NOT NULL CHECK (new_device_id <> ''),
    new_device_pub_key BYTEA NOT NULL CHECK (octet_length(new_device_pub_key) = 32),
    revocation_seq BIGINT NOT NULL CHECK (revocation_seq >= 1),
    risk_until TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'completed', 'cancelled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (issuer, network_instance_id, virtual_ip, target_binding_revision),
    FOREIGN KEY (issuer, network_instance_id) REFERENCES um_network_instances (issuer, network_instance_id)
);

CREATE INDEX um_vip_rebind_operations_new_device
    ON um_vip_rebind_operations (issuer, network_instance_id, new_device_id, status);
