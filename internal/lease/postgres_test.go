package lease

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeRow struct {
	fence   int64
	expires int64
	err     error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	switch len(dest) {
	case 1:
		*(dest[0].(*int64)) = r.expires
	case 2:
		*(dest[0].(*int64)) = r.fence
		*(dest[1].(*int64)) = r.expires
	default:
		return errors.New("unexpected scan shape")
	}
	return nil
}

type fakeResult int64

func (r fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (r fakeResult) RowsAffected() (int64, error) { return int64(r), nil }

type fakeDB struct {
	query string
	args  []any
	row   fakeRow
	rows  int64
	err   error
}

func (d *fakeDB) QueryRowContext(_ context.Context, query string, args ...any) rowScanner {
	d.query, d.args = query, append([]any(nil), args...)
	if d.err != nil {
		return fakeRow{err: d.err}
	}
	return d.row
}

func (d *fakeDB) ExecContext(_ context.Context, query string, args ...any) (sql.Result, error) {
	d.query, d.args = query, append([]any(nil), args...)
	if d.err != nil {
		return nil, d.err
	}
	return fakeResult(d.rows), nil
}

func TestClaimUsesAtomicFencedUpsertAndDatabaseClock(t *testing.T) {
	db := &fakeDB{row: fakeRow{fence: 7, expires: 1800000030}}
	store, err := NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Claim(context.Background(), "job-1", "tenant-1", "worker-a", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got.FencingToken != 7 || got.ExpiresAt != 1800000030 {
		t.Fatalf("unexpected lease: %#v", got)
	}
	if !strings.Contains(db.query, "ON CONFLICT (job_id) DO UPDATE") ||
		!strings.Contains(db.query, "fencing_token = aegis_job_leases.fencing_token + 1") ||
		!strings.Contains(db.query, "lease_expires_at <= floor(extract(epoch FROM clock_timestamp()))::bigint") {
		t.Fatalf("claim is not an atomic fenced upsert: %s", db.query)
	}
}

func TestClaimRejectsHeldLeaseAndTenantMismatch(t *testing.T) {
	store, _ := NewStore(&fakeDB{row: fakeRow{err: sql.ErrNoRows}})
	if _, err := store.Claim(context.Background(), "job-1", "tenant-1", "worker-b", 30*time.Second); err == nil {
		t.Fatal("held or cross-tenant lease was acquired")
	}
}

func TestClaimRejectsInvalidInputs(t *testing.T) {
	db := &fakeDB{}
	store, _ := NewStore(db)
	cases := []struct {
		job, tenant, owner string
		ttl                time.Duration
	}{
		{"../job", "tenant", "worker", 30 * time.Second},
		{"job", "tenant", "worker", time.Second},
		{"job", "tenant", "worker", 6 * time.Minute},
		{"job", "", "worker", 30 * time.Second},
	}
	for _, tc := range cases {
		if _, err := store.Claim(context.Background(), tc.job, tc.tenant, tc.owner, tc.ttl); err == nil {
			t.Fatalf("invalid claim accepted: %#v", tc)
		}
	}
	if db.query != "" {
		t.Fatal("invalid claim reached database")
	}
}

func TestRenewAndReleaseRequireCurrentFence(t *testing.T) {
	db := &fakeDB{row: fakeRow{expires: 1800000045}, rows: 1}
	store, _ := NewStore(db)
	current := Lease{JobID: "job-1", TenantID: "tenant-1", Owner: "worker-a", ExpiresAt: 1800000060, FencingToken: 3}
	renewed, err := store.Renew(context.Background(), current, 45*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.FencingToken != current.FencingToken || renewed.ExpiresAt != 1800000045 {
		t.Fatalf("renewal changed fence or returned wrong expiry: %#v", renewed)
	}
	if !strings.Contains(db.query, "fencing_token = $4") || !strings.Contains(db.query, "lease_expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint") {
		t.Fatalf("renewal does not fence stale owners: %s", db.query)
	}
	if err := store.Release(context.Background(), current); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(db.query, "UPDATE aegis_job_leases") || !strings.Contains(db.query, "fencing_token = $4") {
		t.Fatalf("release must expire, not delete, the lease row: %s", db.query)
	}
}

func TestRenewAndReleaseFailClosedWhenLeaseLost(t *testing.T) {
	db := &fakeDB{row: fakeRow{err: sql.ErrNoRows}, rows: 0}
	store, _ := NewStore(db)
	current := Lease{JobID: "job-1", TenantID: "tenant-1", Owner: "worker-a", ExpiresAt: 1800000060, FencingToken: 3}
	if _, err := store.Renew(context.Background(), current, 30*time.Second); err == nil {
		t.Fatal("stale renewal accepted")
	}
	if err := store.Release(context.Background(), current); err == nil {
		t.Fatal("stale release accepted")
	}
}

func TestStorePropagatesDatabaseErrors(t *testing.T) {
	want := errors.New("database down")
	store, _ := NewStore(&fakeDB{err: want})
	if _, err := store.Claim(context.Background(), "job-1", "tenant-1", "worker-a", 30*time.Second); !errors.Is(err, want) {
		t.Fatalf("claim did not preserve DB error: %v", err)
	}
}

func TestNewStoreRequiresDatabase(t *testing.T) {
	if _, err := NewStore(nil); err == nil {
		t.Fatal("nil database accepted")
	}
}
