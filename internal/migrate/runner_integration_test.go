package migrate

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresMigrationRunner(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AEGIS_TEST_DATABASE_URL is not configured")
	}
	if os.Getenv("AEGIS_TEST_DATABASE_ALLOW_MIGRATIONS") != "1" {
		t.Skip("set AEGIS_TEST_DATABASE_ALLOW_MIGRATIONS=1 to authorize additive migrations on the isolated development database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("open PostgreSQL test database")
	}
	defer db.Close()
	db.SetMaxOpenConns(3)
	if err := db.PingContext(ctx); err != nil {
		t.Fatal("connect to PostgreSQL test database")
	}
	statuses, err := Apply(ctx, db)
	if err != nil {
		t.Fatalf("apply embedded migrations: %v", err)
	}
	for _, status := range statuses {
		if !status.Applied {
			t.Errorf("migration %s is not recorded as applied", status.Version)
		}
	}
	statuses, err = Status(ctx, db)
	if err != nil {
		t.Fatalf("read migration status: %v", err)
	}
	for _, status := range statuses {
		if !status.Applied {
			t.Errorf("migration %s is pending after Apply", status.Version)
		}
	}
}
