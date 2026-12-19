-- Authorization query support indexes.
-- This migration is additive and safe to reapply.

CREATE INDEX IF NOT EXISTS aegis_repository_consent_grant_event_idx
    ON aegis_repository_consent_events (grant_id, event_type);

CREATE INDEX IF NOT EXISTS aegis_repository_grants_installation_lookup_idx
    ON aegis_repository_grants (installation_id, repository_id)
    WHERE revoked_at IS NULL;
