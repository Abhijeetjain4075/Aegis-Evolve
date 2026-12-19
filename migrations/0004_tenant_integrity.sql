-- Tighten repository identity integrity across grant and consent records.
-- Idempotent additive constraints; no customer data is rewritten.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'aegis_repository_grants_repository_id_numeric') THEN
        ALTER TABLE aegis_repository_grants
            ADD CONSTRAINT aegis_repository_grants_repository_id_numeric
            CHECK (repository_id ~ '^[0-9]{1,32}$');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'aegis_repository_consent_repository_id_numeric') THEN
        ALTER TABLE aegis_repository_consent_events
            ADD CONSTRAINT aegis_repository_consent_repository_id_numeric
            CHECK (repository_id ~ '^[0-9]{1,32}$');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'aegis_repository_consent_owner_format') THEN
        ALTER TABLE aegis_repository_consent_events
            ADD CONSTRAINT aegis_repository_consent_owner_format
            CHECK (repository_owner ~ '^[A-Za-z0-9-]{1,39}$');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'aegis_repository_consent_name_format') THEN
        ALTER TABLE aegis_repository_consent_events
            ADD CONSTRAINT aegis_repository_consent_name_format
            CHECK (
                repository_name ~ '^[A-Za-z0-9_.-]{1,100}$'
                AND repository_name NOT IN ('.', '..')
                AND right(repository_name, 1) <> '.'
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'aegis_repository_grants_identity_uq') THEN
        ALTER TABLE aegis_repository_grants
            ADD CONSTRAINT aegis_repository_grants_identity_uq
            UNIQUE (grant_id, tenant_id, provider, repository_id, repository_owner, repository_name, installation_id);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'aegis_repository_consent_grant_identity_fk') THEN
        ALTER TABLE aegis_repository_consent_events
            ADD CONSTRAINT aegis_repository_consent_grant_identity_fk
            FOREIGN KEY (grant_id, tenant_id, provider, repository_id, repository_owner, repository_name, installation_id)
            REFERENCES aegis_repository_grants
                (grant_id, tenant_id, provider, repository_id, repository_owner, repository_name, installation_id)
            ON DELETE RESTRICT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'aegis_control_plane_audit_details_object') THEN
        ALTER TABLE aegis_control_plane_audit
            ADD CONSTRAINT aegis_control_plane_audit_details_object
            CHECK (jsonb_typeof(details) = 'object');
    END IF;
END;
$$;
