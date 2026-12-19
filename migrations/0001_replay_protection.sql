-- Aegis-Evolve durable replay protection and fenced job leases.
-- Apply with a migration runner using a privileged deployment identity.
-- Application roles must not own these tables or alter constraints/triggers.

CREATE TABLE IF NOT EXISTS aegis_capability_replay_nonces (
    jti         text PRIMARY KEY,
    expires_at  bigint NOT NULL CHECK (expires_at > 0),
    consumed_at bigint NOT NULL CHECK (consumed_at > 0),
    CONSTRAINT aegis_replay_jti_length CHECK (char_length(jti) BETWEEN 1 AND 128)
);

CREATE INDEX IF NOT EXISTS aegis_capability_replay_expiry_idx
    ON aegis_capability_replay_nonces (expires_at);

COMMENT ON TABLE aegis_capability_replay_nonces IS
    'One-time capability nonce registry. Unique jti plus atomic expiry-aware UPSERT serializes consumption across application instances.';

CREATE TABLE IF NOT EXISTS aegis_job_leases (
    job_id           text PRIMARY KEY,
    tenant_id        text NOT NULL,
    lease_owner      text NOT NULL,
    lease_expires_at bigint NOT NULL CHECK (lease_expires_at > 0),
    fencing_token    bigint NOT NULL CHECK (fencing_token > 0),
    updated_at       bigint NOT NULL CHECK (updated_at > 0),
    CONSTRAINT aegis_job_lease_job_id_length CHECK (char_length(job_id) BETWEEN 1 AND 128),
    CONSTRAINT aegis_job_lease_tenant_id_length CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    CONSTRAINT aegis_job_lease_owner_length CHECK (char_length(lease_owner) BETWEEN 1 AND 128)
);

CREATE INDEX IF NOT EXISTS aegis_job_leases_expiry_idx
    ON aegis_job_leases (lease_expires_at);

COMMENT ON TABLE aegis_job_leases IS
    'Cross-instance job lease registry. Monotonically increasing fencing_token prevents stale lease holders from renewing or releasing a newer lease.';
