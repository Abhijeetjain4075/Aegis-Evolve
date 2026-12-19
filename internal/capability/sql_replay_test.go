package capability

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

type replayResult int64

func (r replayResult) LastInsertId() (int64, error) { return 0, nil }
func (r replayResult) RowsAffected() (int64, error) { return int64(r), nil }

type replayDB struct {
	query string
	args  []any
	rows  int64
	err   error
}

func (d *replayDB) ExecContext(_ context.Context, query string, args ...any) (sql.Result, error) {
	d.query = query
	d.args = append([]any(nil), args...)
	if d.err != nil {
		return nil, d.err
	}
	return replayResult(d.rows), nil
}

func TestSQLReplayGuardUsesAtomicUniqueKeyUpsert(t *testing.T) {
	db := &replayDB{rows: 1}
	guard, err := NewSQLReplayGuard(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := guard.ConsumeContext(context.Background(), "nonce-1", 200, 100); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(db.query, "ON CONFLICT (jti) DO UPDATE") ||
		!strings.Contains(db.query, "WHERE aegis_capability_replay_nonces.expires_at <= floor(extract(epoch FROM clock_timestamp()))::bigint") {
		t.Fatalf("replay operation is not an expiry-aware atomic upsert: %s", db.query)
	}
	if len(db.args) != 2 || db.args[0] != "nonce-1" || db.args[1] != int64(200) {
		t.Fatalf("unexpected SQL arguments: %#v", db.args)
	}
}

func TestSQLReplayGuardRejectsConflict(t *testing.T) {
	guard, _ := NewSQLReplayGuard(&replayDB{rows: 0})
	if err := guard.Consume("nonce-1", 200, 100); err == nil {
		t.Fatal("duplicate nonce was accepted")
	}
}

func TestSQLReplayGuardRejectsInvalidInputsBeforeDatabase(t *testing.T) {
	db := &replayDB{rows: 1}
	guard, _ := NewSQLReplayGuard(db)
	for _, tc := range []struct {
		jti string
		exp int64
		now int64
	}{
		{"", 200, 100},
		{" nonce", 200, 100},
		{strings.Repeat("x", 129), 200, 100},
		{"nonce", 100, 100},
		{"nonce", 200, 0},
	} {
		if err := guard.Consume(tc.jti, tc.exp, tc.now); err == nil {
			t.Fatalf("invalid input accepted: %#v", tc)
		}
	}
	if db.query != "" {
		t.Fatal("invalid input reached database")
	}
}

func TestSQLReplayGuardPropagatesDatabaseErrors(t *testing.T) {
	want := errors.New("database unavailable")
	guard, _ := NewSQLReplayGuard(&replayDB{err: want})
	if err := guard.Consume("nonce-1", 200, 100); !errors.Is(err, want) {
		t.Fatalf("database error not preserved: %v", err)
	}
}

func TestSQLReplayGuardRequiresDatabase(t *testing.T) {
	if _, err := NewSQLReplayGuard(nil); err == nil {
		t.Fatal("nil database accepted")
	}
	var guard *SQLReplayGuard
	if err := guard.Consume("nonce-1", 200, 100); err == nil {
		t.Fatal("nil guard accepted")
	}
}

func TestPruneExpiredIsBoundedAndSkipsLockedRows(t *testing.T) {
	db := &replayDB{rows: 12}
	guard, _ := NewSQLReplayGuard(db)
	deleted, err := guard.PruneExpired(context.Background(), 50)
	if err != nil || deleted != 12 {
		t.Fatalf("unexpected prune result: deleted=%d err=%v", deleted, err)
	}
	if !strings.Contains(db.query, "FOR UPDATE SKIP LOCKED") || !strings.Contains(db.query, "LIMIT $1") || len(db.args) != 1 || db.args[0] != 50 {
		t.Fatalf("cleanup is not bounded and concurrency-safe: %s %#v", db.query, db.args)
	}
	if _, err := guard.PruneExpired(context.Background(), 10001); err == nil {
		t.Fatal("unbounded cleanup request accepted")
	}
}
