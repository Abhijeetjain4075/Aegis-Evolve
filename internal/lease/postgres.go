// Package lease provides PostgreSQL-backed, fenced job leases.
package lease

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	MinTTL = 5 * time.Second
	MaxTTL = 5 * time.Minute
)

type rowScanner interface {
	Scan(dest ...any) error
}

type DB interface {
	QueryRowContext(ctx context.Context, query string, args ...any) rowScanner
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// SQLDB is the standard database/sql surface implemented by *sql.DB and *sql.Conn.
type SQLDB interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type sqlDBAdapter struct{ db SQLDB }

func (a sqlDBAdapter) QueryRowContext(ctx context.Context, query string, args ...any) rowScanner {
	return a.db.QueryRowContext(ctx, query, args...)
}
func (a sqlDBAdapter) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return a.db.ExecContext(ctx, query, args...)
}

// NewSQLStore adapts database/sql pools or pinned connections to the lease store.
func NewSQLStore(db SQLDB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("lease database is required")
	}
	return NewStore(sqlDBAdapter{db: db})
}

type Lease struct {
	JobID        string
	TenantID     string
	Owner        string
	ExpiresAt    int64
	FencingToken int64
}

type Store struct {
	db DB
}

func NewStore(db DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("lease database is required")
	}
	return &Store{db: db}, nil
}

const claimSQL = `
INSERT INTO aegis_job_leases
    (job_id, tenant_id, lease_owner, lease_expires_at, fencing_token, updated_at)
VALUES (
    $1, $2, $3,
    floor(extract(epoch FROM clock_timestamp()))::bigint + $4,
    1,
    floor(extract(epoch FROM clock_timestamp()))::bigint
)
ON CONFLICT (job_id) DO UPDATE
SET lease_owner = EXCLUDED.lease_owner,
    lease_expires_at = EXCLUDED.lease_expires_at,
    fencing_token = aegis_job_leases.fencing_token + 1,
    updated_at = EXCLUDED.updated_at
WHERE aegis_job_leases.tenant_id = EXCLUDED.tenant_id
  AND aegis_job_leases.lease_expires_at <= floor(extract(epoch FROM clock_timestamp()))::bigint
RETURNING fencing_token, lease_expires_at
`

const renewSQL = `
UPDATE aegis_job_leases
SET lease_expires_at = floor(extract(epoch FROM clock_timestamp()))::bigint + $5,
    updated_at = floor(extract(epoch FROM clock_timestamp()))::bigint
WHERE job_id = $1 AND tenant_id = $2 AND lease_owner = $3
  AND fencing_token = $4
  AND lease_expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint
RETURNING lease_expires_at
`

const releaseSQL = `
UPDATE aegis_job_leases
SET lease_expires_at = floor(extract(epoch FROM clock_timestamp()))::bigint,
    updated_at = floor(extract(epoch FROM clock_timestamp()))::bigint
WHERE job_id = $1 AND tenant_id = $2 AND lease_owner = $3
  AND fencing_token = $4
  AND lease_expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint
`

func (s *Store) Claim(ctx context.Context, jobID, tenantID, owner string, ttl time.Duration) (Lease, error) {
	if s == nil || s.db == nil {
		return Lease{}, fmt.Errorf("lease database is required")
	}
	if ctx == nil || !validID(jobID) || !validID(tenantID) || !validID(owner) || ttl < MinTTL || ttl > MaxTTL || ttl%time.Second != 0 {
		return Lease{}, fmt.Errorf("invalid job lease claim")
	}
	var fence, expires int64
	err := s.db.QueryRowContext(ctx, claimSQL, jobID, tenantID, owner, int64(ttl/time.Second)).Scan(&fence, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Lease{}, fmt.Errorf("job lease is held or tenant binding mismatched")
	}
	if err != nil {
		return Lease{}, fmt.Errorf("claim job lease: %w", err)
	}
	if fence <= 0 || expires <= 0 {
		return Lease{}, fmt.Errorf("database returned invalid lease metadata")
	}
	return Lease{JobID: jobID, TenantID: tenantID, Owner: owner, ExpiresAt: expires, FencingToken: fence}, nil
}

func (s *Store) Renew(ctx context.Context, current Lease, ttl time.Duration) (Lease, error) {
	if s == nil || s.db == nil {
		return Lease{}, fmt.Errorf("lease database is required")
	}
	if ctx == nil || !validLease(current) || ttl < MinTTL || ttl > MaxTTL || ttl%time.Second != 0 {
		return Lease{}, fmt.Errorf("invalid job lease renewal")
	}
	var expires int64
	err := s.db.QueryRowContext(ctx, renewSQL, current.JobID, current.TenantID, current.Owner, current.FencingToken, int64(ttl/time.Second)).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Lease{}, fmt.Errorf("job lease lost or fencing token is stale")
	}
	if err != nil {
		return Lease{}, fmt.Errorf("renew job lease: %w", err)
	}
	if expires <= 0 {
		return Lease{}, fmt.Errorf("database returned invalid lease expiry")
	}
	current.ExpiresAt = expires
	return current, nil
}

func (s *Store) Release(ctx context.Context, current Lease) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("lease database is required")
	}
	if ctx == nil || !validLease(current) {
		return fmt.Errorf("invalid job lease release")
	}
	result, err := s.db.ExecContext(ctx, releaseSQL, current.JobID, current.TenantID, current.Owner, current.FencingToken)
	if err != nil {
		return fmt.Errorf("release job lease: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect job lease release: %w", err)
	}
	if affected != 1 {
		return fmt.Errorf("job lease lost or fencing token is stale")
	}
	return nil
}

func validLease(l Lease) bool {
	return validID(l.JobID) && validID(l.TenantID) && validID(l.Owner) && l.ExpiresAt > 0 && l.FencingToken > 0
}

func validID(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') &&
			!(r >= '0' && r <= '9') && r != '-' && r != '_' && r != '.' {
			return false
		}
	}
	return true
}
