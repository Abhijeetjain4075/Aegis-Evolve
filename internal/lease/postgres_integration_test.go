package lease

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

func TestPostgresJobLeaseConcurrentClaimsAndFencing(t *testing.T) {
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
	jobID := fmt.Sprintf("integration-job-%d", time.Now().UnixNano())
	tenantID := "integration-tenant"
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), "DELETE FROM aegis_job_leases WHERE job_id = $1", jobID)
	})

	var winners atomic.Int32
	var winnerMu sync.Mutex
	var winner Lease
	var wg sync.WaitGroup
	ready := make(chan int, workers)
	setupErrs := make(chan error, workers)
	errs := make(chan error, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		owner := fmt.Sprintf("worker-%d", i)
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
			store, err := NewSQLStore(conn)
			if err != nil {
				errs <- err
				return
			}
			got, err := store.Claim(ctx, jobID, tenantID, owner, 2*time.Minute)
			if err != nil {
				errs <- err
				return
			}
			winners.Add(1)
			winnerMu.Lock()
			winner = got
			winnerMu.Unlock()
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
		t.Fatalf("expected exactly one lease claimant, got %d (rejections: %d)", got, len(errs))
	}
	if winner.FencingToken != 1 {
		t.Fatalf("first fencing token = %d, want 1", winner.FencingToken)
	}
	if _, err := db.ExecContext(ctx, "UPDATE aegis_job_leases SET lease_expires_at = 1 WHERE job_id = $1", jobID); err != nil {
		t.Fatal(err)
	}
	store, err := NewSQLStore(db)
	if err != nil {
		t.Fatal(err)
	}
	reacquired, err := store.Claim(ctx, jobID, tenantID, "worker-after-expiry", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if reacquired.FencingToken != winner.FencingToken+1 {
		t.Fatalf("reacquired fencing token = %d, want %d", reacquired.FencingToken, winner.FencingToken+1)
	}
	if err := store.Release(ctx, winner); err == nil {
		t.Fatal("stale lease holder released a newer lease")
	}
	if err := store.Release(ctx, reacquired); err != nil {
		t.Fatalf("current lease holder could not release: %v", err)
	}
}
