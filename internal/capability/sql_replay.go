package capability

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// SQLExecer is implemented by *sql.DB and *sql.Tx. The caller must use a
// PostgreSQL connection to the schema in migrations/0001_replay_protection.sql.
type SQLExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// SQLReplayGuard provides cross-process, cross-instance one-time consumption.
// The database unique constraint and single-statement UPSERT are the
// serialization point; do not replace this with a read-then-write sequence.
type SQLReplayGuard struct {
	db SQLExecer
}

func NewSQLReplayGuard(db SQLExecer) (*SQLReplayGuard, error) {
	if db == nil {
		return nil, fmt.Errorf("replay database is required")
	}
	return &SQLReplayGuard{db: db}, nil
}

const consumeReplaySQL = `
INSERT INTO aegis_capability_replay_nonces (jti, expires_at, consumed_at)
SELECT $1, $2, clock.now
FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS now) AS clock
WHERE $2 > clock.now
ON CONFLICT (jti) DO UPDATE
SET expires_at = EXCLUDED.expires_at,
    consumed_at = floor(extract(epoch FROM clock_timestamp()))::bigint
WHERE aegis_capability_replay_nonces.expires_at <= floor(extract(epoch FROM clock_timestamp()))::bigint
  AND EXCLUDED.expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint
`

const pruneReplaySQL = `
DELETE FROM aegis_capability_replay_nonces
WHERE jti IN (
    SELECT jti
    FROM aegis_capability_replay_nonces
    WHERE expires_at <= floor(extract(epoch FROM clock_timestamp()))::bigint
    ORDER BY expires_at
    FOR UPDATE SKIP LOCKED
    LIMIT $1
)
`

// Consume implements ReplayGuard with a bounded fallback deadline. Request
// handlers should prefer ConsumeContext to propagate their own cancellation.
func (g *SQLReplayGuard) Consume(jti string, expiresAt int64, now int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return g.ConsumeContext(ctx, jti, expiresAt, now)
}

// ConsumeContext allows request cancellation and deadlines to reach PostgreSQL.
// PostgreSQL server time decides whether a nonce is already expired and may
// be reclaimed; a skewed application clock cannot insert an expired capability.
func (g *SQLReplayGuard) ConsumeContext(ctx context.Context, jti string, expiresAt int64, now int64) error {
	if g == nil || g.db == nil {
		return fmt.Errorf("replay database is required")
	}
	if ctx == nil || jti == "" || len(jti) > 128 || strings.TrimSpace(jti) != jti ||
		expiresAt <= now || now <= 0 {
		return fmt.Errorf("invalid replay-guard input")
	}
	result, err := g.db.ExecContext(ctx, consumeReplaySQL, jti, expiresAt)
	if err != nil {
		return fmt.Errorf("consume capability nonce: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect replay consumption result: %w", err)
	}
	if affected != 1 {
		return fmt.Errorf("capability has already been consumed or expired")
	}
	return nil
}

// PruneExpired removes at most limit expired nonce rows. Run as bounded
// maintenance; active capabilities are never eligible for deletion.
func (g *SQLReplayGuard) PruneExpired(ctx context.Context, limit int) (int64, error) {
	if g == nil || g.db == nil {
		return 0, fmt.Errorf("replay database is required")
	}
	if ctx == nil || limit < 1 || limit > 10000 {
		return 0, fmt.Errorf("invalid replay cleanup request")
	}
	result, err := g.db.ExecContext(ctx, pruneReplaySQL, limit)
	if err != nil {
		return 0, fmt.Errorf("prune expired capability nonces: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("inspect replay cleanup result: %w", err)
	}
	return affected, nil
}

var _ ReplayGuard = (*SQLReplayGuard)(nil)
var _ ContextReplayGuard = (*SQLReplayGuard)(nil)
var _ SQLExecer = (*sql.DB)(nil)
