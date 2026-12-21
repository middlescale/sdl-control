CREATE TABLE um_network_instances (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    network_instance_id UUID NOT NULL,
    network_key TEXT NOT NULL CHECK (network_key <> ''),
    revision NUMERIC NOT NULL DEFAULT 0 CHECK (revision = trunc(revision) AND revision BETWEEN 0 AND 18446744073709551615),
    issuance_seq NUMERIC NOT NULL DEFAULT 0 CHECK (issuance_seq = trunc(issuance_seq) AND issuance_seq BETWEEN 0 AND 18446744073709551615),
    signed_manifest BYTEA,
    published_input_seq NUMERIC,
    shadow_conflict_at TIMESTAMPTZ,
    shadow_input_seq NUMERIC NOT NULL DEFAULT 0 CHECK (shadow_input_seq = trunc(shadow_input_seq) AND shadow_input_seq BETWEEN 0 AND 18446744073709551615),
    retired_at TIMESTAMPTZ,
    PRIMARY KEY (issuer, network_instance_id),
    CHECK ((issuance_seq = 0 AND signed_manifest IS NULL) OR
           (issuance_seq > 0 AND signed_manifest IS NOT NULL AND octet_length(signed_manifest) > 0))
);

CREATE UNIQUE INDEX um_network_instances_active_name
    ON um_network_instances (issuer, network_key) WHERE retired_at IS NULL;

CREATE TABLE um_network_members (
    issuer TEXT NOT NULL,
    network_instance_id UUID NOT NULL,
    device_id TEXT NOT NULL CHECK (device_id <> ''),
    virtual_ip INET NOT NULL CHECK (family(virtual_ip) = 4 AND masklen(virtual_ip) = 32),
    device_pub_key BYTEA NOT NULL CHECK (octet_length(device_pub_key) = 32),
    authorized_until TIMESTAMPTZ NOT NULL,
    binding_revision NUMERIC NOT NULL CHECK (binding_revision = trunc(binding_revision) AND binding_revision BETWEEN 1 AND 18446744073709551615),
    PRIMARY KEY (issuer, network_instance_id, device_id),
    UNIQUE (issuer, network_instance_id, virtual_ip),
    FOREIGN KEY (issuer, network_instance_id) REFERENCES um_network_instances (issuer, network_instance_id)
);

CREATE TABLE um_network_retired_bindings (
    issuer TEXT NOT NULL,
    network_instance_id UUID NOT NULL,
    device_id TEXT NOT NULL CHECK (device_id <> ''),
    virtual_ip INET NOT NULL CHECK (family(virtual_ip) = 4 AND masklen(virtual_ip) = 32),
    device_pub_key BYTEA NOT NULL CHECK (octet_length(device_pub_key) = 32),
    binding_revision NUMERIC NOT NULL CHECK (binding_revision = trunc(binding_revision) AND binding_revision BETWEEN 1 AND 18446744073709551615),
    cooldown_until TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, network_instance_id, device_id, binding_revision),
    FOREIGN KEY (issuer, network_instance_id) REFERENCES um_network_instances (issuer, network_instance_id)
);

CREATE INDEX um_network_retired_bindings_address
    ON um_network_retired_bindings (issuer, network_instance_id, virtual_ip, cooldown_until);
