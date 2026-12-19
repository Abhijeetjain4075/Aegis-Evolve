-- Aegis-Evolve tenant identity, repository consent, and append-only audit foundation.
CREATE TABLE IF NOT EXISTS aegis_schema_migrations (
    version      text PRIMARY KEY,
    checksum     text NOT NULL CHECK (checksum ~ '^[a-f0-9]{64}$'),
    applied_at   timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Additive development migration. Apply with a privileged migration identity.
-- Runtime application roles must not own these tables or alter their constraints/triggers.

CREATE TABLE IF NOT EXISTS aegis_tenants (
    tenant_id   text PRIMARY KEY,
    display_name text NOT NULL,
    status      text NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'active', 'suspended', 'closed')),
    created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT aegis_tenant_id_format
        CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{2,63}$'),
    CONSTRAINT aegis_tenant_display_name
        CHECK (char_length(btrim(display_name)) BETWEEN 1 AND 160)
);

CREATE TABLE IF NOT EXISTS aegis_principals (
    principal_id text PRIMARY KEY,
    issuer       text NOT NULL,
    subject      text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT aegis_principal_id_length CHECK (char_length(principal_id) BETWEEN 3 AND 256),
    CONSTRAINT aegis_principal_issuer_length CHECK (char_length(issuer) BETWEEN 1 AND 256),
    CONSTRAINT aegis_principal_subject_length CHECK (char_length(subject) BETWEEN 1 AND 256),
    CONSTRAINT aegis_principal_issuer_subject UNIQUE (issuer, subject)
);

CREATE TABLE IF NOT EXISTS aegis_tenant_memberships (
    tenant_id    text NOT NULL REFERENCES aegis_tenants(tenant_id) ON DELETE RESTRICT,
    principal_id text NOT NULL REFERENCES aegis_principals(principal_id) ON DELETE RESTRICT,
    role         text NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'auditor')),
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at   timestamptz,
    PRIMARY KEY (tenant_id, principal_id),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX IF NOT EXISTS aegis_memberships_principal_active_idx
    ON aegis_tenant_memberships (principal_id, tenant_id)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS aegis_repository_grants (
    grant_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       text NOT NULL REFERENCES aegis_tenants(tenant_id) ON DELETE RESTRICT,
    provider        text NOT NULL DEFAULT 'github' CHECK (provider = 'github'),
    repository_id   text NOT NULL,
    repository_owner text NOT NULL,
    repository_name text NOT NULL,
    installation_id bigint NOT NULL CHECK (installation_id > 0),
    granted_by      text NOT NULL REFERENCES aegis_principals(principal_id) ON DELETE RESTRICT,
    consent_version text NOT NULL,
    granted_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at      timestamptz,
    revoked_at      timestamptz,
    CHECK (char_length(repository_id) BETWEEN 1 AND 32),
    CHECK (repository_owner ~ '^[A-Za-z0-9-]{1,39}$'),
    CHECK (repository_name ~ '^[A-Za-z0-9_.-]{1,100}$'),
    CHECK (repository_name NOT IN ('.', '..') AND right(repository_name, 1) <> '.'),
    CHECK (char_length(consent_version) BETWEEN 1 AND 64),
    CHECK (expires_at IS NULL OR expires_at > granted_at),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS aegis_repository_grants_active_tenant_repo_uq
    ON aegis_repository_grants (tenant_id, provider, repository_id)
    WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS aegis_repository_grants_active_repo_uq
    ON aegis_repository_grants (provider, repository_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS aegis_repository_grants_tenant_active_idx
    ON aegis_repository_grants (tenant_id, granted_at DESC)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS aegis_repository_consent_events (
    event_id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    grant_id         uuid NOT NULL REFERENCES aegis_repository_grants(grant_id) ON DELETE RESTRICT,
    tenant_id        text NOT NULL REFERENCES aegis_tenants(tenant_id) ON DELETE RESTRICT,
    actor_principal  text NOT NULL REFERENCES aegis_principals(principal_id) ON DELETE RESTRICT,
    event_type       text NOT NULL CHECK (event_type IN ('granted', 'revoked', 'renewed')),
    provider         text NOT NULL CHECK (provider = 'github'),
    repository_id    text NOT NULL,
    repository_owner text NOT NULL,
    repository_name  text NOT NULL,
    installation_id  bigint NOT NULL CHECK (installation_id > 0),
    permission_scope jsonb NOT NULL,
    consent_version  text NOT NULL,
    occurred_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    request_id       text NOT NULL,
    evidence_sha256  text,
    CHECK (permission_scope = '{"contents":"read","metadata":"read"}'::jsonb),
    CHECK (char_length(request_id) BETWEEN 1 AND 128),
    CHECK (evidence_sha256 IS NULL OR evidence_sha256 ~ '^[a-f0-9]{64}$')
);

CREATE INDEX IF NOT EXISTS aegis_repository_consent_tenant_time_idx
    ON aegis_repository_consent_events (tenant_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS aegis_control_plane_audit (
    event_id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      text REFERENCES aegis_tenants(tenant_id) ON DELETE RESTRICT,
    actor_principal text REFERENCES aegis_principals(principal_id) ON DELETE RESTRICT,
    event_type     text NOT NULL,
    resource_type  text NOT NULL,
    resource_id    text NOT NULL,
    request_id     text NOT NULL,
    details        jsonb NOT NULL DEFAULT '{}'::jsonb,
    occurred_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
    previous_hash  text,
    event_hash     text NOT NULL,
    CHECK (char_length(event_type) BETWEEN 1 AND 128),
    CHECK (char_length(resource_type) BETWEEN 1 AND 64),
    CHECK (char_length(resource_id) BETWEEN 1 AND 256),
    CHECK (char_length(request_id) BETWEEN 1 AND 128),
    CHECK (previous_hash IS NULL OR previous_hash ~ '^[a-f0-9]{64}$'),
    CHECK (event_hash ~ '^[a-f0-9]{64}$')
);

CREATE INDEX IF NOT EXISTS aegis_control_plane_audit_tenant_time_idx
    ON aegis_control_plane_audit (tenant_id, occurred_at DESC);

CREATE OR REPLACE FUNCTION aegis_reject_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Aegis audit and consent event rows are append-only';
END;
$$;

DROP TRIGGER IF EXISTS aegis_repository_consent_append_only
    ON aegis_repository_consent_events;
CREATE TRIGGER aegis_repository_consent_append_only
    BEFORE UPDATE OR DELETE ON aegis_repository_consent_events
    FOR EACH ROW EXECUTE FUNCTION aegis_reject_audit_mutation();

DROP TRIGGER IF EXISTS aegis_control_plane_audit_append_only
    ON aegis_control_plane_audit;
CREATE TRIGGER aegis_control_plane_audit_append_only
    BEFORE UPDATE OR DELETE ON aegis_control_plane_audit
    FOR EACH ROW EXECUTE FUNCTION aegis_reject_audit_mutation();

COMMENT ON TABLE aegis_tenants IS
    'Tenant lifecycle. New tenants default to pending and require explicit activation after verified identity and repository consent.';
COMMENT ON TABLE aegis_principals IS
    'External identity subjects keyed by issuer and immutable provider subject; email is deliberately not an identity key.';
COMMENT ON TABLE aegis_repository_grants IS
    'Current repository authorization state. A row is not trusted until the GitHub installation and actor authorization are independently verified.';
COMMENT ON TABLE aegis_repository_consent_events IS
    'Append-only evidence of repository grant, renewal, and revocation with an exact read-only permission scope.';
COMMENT ON TABLE aegis_control_plane_audit IS
    'Append-only control-plane audit events. Hash calculation and external checkpoint publication are application responsibilities.';
