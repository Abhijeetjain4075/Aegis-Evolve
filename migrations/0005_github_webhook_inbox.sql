-- Durable, idempotent receipt of security-relevant GitHub App lifecycle events.
-- Raw webhook bodies are intentionally not persisted; only normalized metadata is retained.

CREATE TABLE IF NOT EXISTS aegis_github_webhook_inbox (
    delivery_id          text PRIMARY KEY,
    event_name           text NOT NULL,
    action               text NOT NULL,
    installation_id      bigint NOT NULL CHECK (installation_id > 0),
    repositories_current jsonb NOT NULL DEFAULT '[]'::jsonb,
    repositories_added  jsonb NOT NULL DEFAULT '[]'::jsonb,
    repositories_removed jsonb NOT NULL DEFAULT '[]'::jsonb,
    repository_selection text,
    payload_sha256       text NOT NULL CHECK (payload_sha256 ~ '^[a-f0-9]{64}$'),
    received_at          timestamptz NOT NULL DEFAULT clock_timestamp(),
    processed_at         timestamptz,
    processing_attempts  integer NOT NULL DEFAULT 0 CHECK (processing_attempts >= 0),
    last_error           text,
    CONSTRAINT aegis_github_webhook_delivery_length CHECK (char_length(delivery_id) = 36),
    CONSTRAINT aegis_github_webhook_event CHECK (event_name IN ('installation', 'installation_repositories')),
    CONSTRAINT aegis_github_webhook_action_length CHECK (char_length(action) BETWEEN 1 AND 64),
    CONSTRAINT aegis_github_webhook_repository_selection CHECK (repository_selection IS NULL OR repository_selection IN ('all', 'selected')),
    CONSTRAINT aegis_github_webhook_repository_arrays CHECK (
        CASE WHEN jsonb_typeof(repositories_current) = 'array' THEN jsonb_array_length(repositories_current) <= 10000 ELSE false END
        AND CASE WHEN jsonb_typeof(repositories_added) = 'array' THEN jsonb_array_length(repositories_added) <= 10000 ELSE false END
        AND CASE WHEN jsonb_typeof(repositories_removed) = 'array' THEN jsonb_array_length(repositories_removed) <= 10000 ELSE false END
    ),
    CONSTRAINT aegis_github_webhook_last_error_length CHECK (last_error IS NULL OR char_length(last_error) <= 2048)
);

CREATE INDEX IF NOT EXISTS aegis_github_webhook_pending_idx
    ON aegis_github_webhook_inbox (received_at)
    WHERE processed_at IS NULL;

CREATE INDEX IF NOT EXISTS aegis_github_webhook_installation_idx
    ON aegis_github_webhook_inbox (installation_id, received_at DESC);

COMMENT ON TABLE aegis_github_webhook_inbox IS
    'Idempotent inbox for verified GitHub App installation/repository lifecycle events. Stores normalized metadata and digest, never raw webhook payloads.';
