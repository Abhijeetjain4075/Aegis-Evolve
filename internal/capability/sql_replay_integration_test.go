package capability

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresReplayGuardConcurrentConsumption(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AEGIS_TEST_DATABASE_URL is not set; skipping live PostgreSQL race test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const workers = 16
	db.SetMaxOpenConns(workers)
	db.SetMaxIdleConns(workers)
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("connect to integration database: %v", err)
	}
	jti := fmt.Sprintf("integration-replay-%d", time.Now().UnixNano())
	expiresAt := time.Now().Add(10 * time.Minute).Unix()
	now := time.Now().Unix()
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), "DELETE FROM aegis_capability_replay_nonces WHERE jti = $1", jti)
	})

	var winners atomic.Int32
	var wg sync.WaitGroup
	ready := make(chan int, workers)
	setupErrs := make(chan error, workers)
	errs := make(chan error, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := db.Conn(ctx)
			if err != nil {
				setupErrs <- err
				return
			}
			defer conn.Close()
			var pid int
			if err := conn.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
				setupErrs <- err
				return
			}
			ready <- pid
			<-start
			guard, err := NewSQLReplayGuard(conn)
			if err != nil {
				errs <- err
				return
			}
			if err := guard.ConsumeContext(ctx, jti, expiresAt, now); err != nil {
				errs <- err
				return
			}
			winners.Add(1)
		}()
	}
	pids := make(map[int]bool, workers)
	for i := 0; i < workers; i++ {
		select {
		case pid := <-ready:
			if pids[pid] {
				close(start)
				wg.Wait()
				t.Fatalf("workers unexpectedly shared PostgreSQL backend pid %d", pid)
			}
			pids[pid] = true
		case err := <-setupErrs:
			close(start)
			wg.Wait()
			t.Fatalf("prepare independent PostgreSQL session: %v", err)
		case <-ctx.Done():
			close(start)
			wg.Wait()
			t.Fatal("timed out preparing independent PostgreSQL sessions")
		}
	}
	close(start)
	wg.Wait()
	close(errs)
	if len(pids) != workers {
		t.Fatalf("used %d independent PostgreSQL sessions, want %d", len(pids), workers)
	}
	if got := winners.Load(); got != 1 {
		t.Fatalf("expected exactly one nonce consumer, got %d (rejections: %d)", got, len(errs))
	}
	if len(errs) != workers-1 {
		t.Fatalf("expected %d replay rejections, got %d", workers-1, len(errs))
	}
}
