package githubwebhook

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresWebhookInboxDeduplicatesAndRejectsDeliveryReuse(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AEGIS_TEST_DATABASE_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("open PostgreSQL test database")
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		t.Fatal("connect to PostgreSQL test database")
	}
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.aegis_github_webhook_inbox') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatal("inspect webhook inbox schema")
	}
	if !exists {
		t.Skip("migration 0005 has not been applied to the test database")
	}
	store, err := NewSQLStore(db)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("%08x-cc78-11e3-81ab-4c9367dc0958", time.Now().UnixNano()&0xffffffff)
	defer func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM aegis_github_webhook_inbox WHERE delivery_id = $1`, id)
	}()
	first := Delivery{ID: id, Event: "installation", Action: "created", InstallationID: 42, RepositoriesCurrent: []int64{1, 2}, PayloadSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	inserted, err := store.Record(ctx, first)
	if err != nil || !inserted {
		t.Fatalf("first insert: inserted=%v err=%v", inserted, err)
	}
	inserted, err = store.Record(ctx, first)
	if err != nil || inserted {
		t.Fatalf("duplicate insert: inserted=%v err=%v", inserted, err)
	}
	conflict := first
	conflict.PayloadSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := store.Record(ctx, conflict); !errors.Is(err, ErrDeliveryConflict) {
		t.Fatalf("delivery ID reuse error = %v, want ErrDeliveryConflict", err)
	}
}
