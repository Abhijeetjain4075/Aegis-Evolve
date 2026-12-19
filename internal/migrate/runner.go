// Package migrate applies Aegis PostgreSQL migrations transactionally and
// serializes concurrent migrators with a PostgreSQL advisory lock.
package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abhijeetjain4075/aegis-evolve/migrations"
)

const advisoryLockID int64 = 0x4145474953

var migrationNamePattern = regexp.MustCompile(`^[0-9]{4}_[a-z0-9_]+\.sql$`)

var ErrChecksumMismatch = errors.New("applied migration checksum does not match embedded source")

type Migration struct {
	Version  string
	SQL      string
	Checksum string
}

type MigrationStatus struct {
	Version  string
	Checksum string
	Applied  bool
}

func Embedded() ([]Migration, error) {
	entries, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}
	out := make([]Migration, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		if !migrationNamePattern.MatchString(entry.Name()) {
			return nil, fmt.Errorf("invalid migration filename %q", entry.Name())
		}
		body, err := fs.ReadFile(migrations.Files, filepath.ToSlash(entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", entry.Name(), err)
		}
		sum := sha256.Sum256(body)
		out = append(out, Migration{
			Version:  entry.Name(),
			SQL:      string(body),
			Checksum: hex.EncodeToString(sum[:]),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	if len(out) == 0 {
		return nil, errors.New("no embedded SQL migrations found")
	}
	for i := range out {
		sequence, err := strconv.Atoi(out[i].Version[:4])
		if err != nil || sequence != i+1 {
			return nil, fmt.Errorf("migration sequence gap or invalid sequence at %q; expected %04d", out[i].Version, i+1)
		}
		if i > 0 && out[i-1].Version >= out[i].Version {
			return nil, fmt.Errorf("migration versions are not strictly ordered: %q then %q", out[i-1].Version, out[i].Version)
		}
	}
	return out, nil
}

// Status reads the migration ledger without changing database state. A fresh
// database without a ledger reports every embedded migration as pending.
func Status(ctx context.Context, db *sql.DB) ([]MigrationStatus, error) {
	if db == nil {
		return nil, errors.New("migration database is required")
	}
	all, err := Embedded()
	if err != nil {
		return nil, err
	}
	var ledgerExists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.aegis_schema_migrations') IS NOT NULL`).Scan(&ledgerExists); err != nil {
		return nil, fmt.Errorf("inspect migration ledger: %w", err)
	}
	applied := make(map[string]string)
	if ledgerExists {
		rows, err := db.QueryContext(ctx, `SELECT version, checksum FROM aegis_schema_migrations ORDER BY version`)
		if err != nil {
			return nil, fmt.Errorf("read migration ledger: %w", err)
		}
		for rows.Next() {
			var version, checksum string
			if err := rows.Scan(&version, &checksum); err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan migration ledger: %w", err)
			}
			applied[version] = checksum
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("iterate migration ledger: %w", err)
		}
		if err := rows.Close(); err != nil {
			return nil, fmt.Errorf("close migration ledger rows: %w", err)
		}
	}
	result := make([]MigrationStatus, 0, len(all))
	known := make(map[string]struct{}, len(all))
	for _, migration := range all {
		known[migration.Version] = struct{}{}
		checksum, ok := applied[migration.Version]
		if ok && checksum != migration.Checksum {
			return nil, fmt.Errorf("%w: %s", ErrChecksumMismatch, migration.Version)
		}
		result = append(result, MigrationStatus{Version: migration.Version, Checksum: migration.Checksum, Applied: ok})
	}
	for version := range applied {
		if _, ok := known[version]; !ok {
			return nil, fmt.Errorf("database contains unknown migration %q; refusing implicit downgrade", version)
		}
	}
	return result, nil
}

// Apply applies all pending migrations. It uses one dedicated PostgreSQL
// session for an advisory lock and each migration transaction. Each migration
// body and its ledger insert commit atomically. It never logs the DSN.
func Apply(ctx context.Context, db *sql.DB) ([]MigrationStatus, error) {
	if db == nil {
		return nil, errors.New("migration database is required")
	}
	all, err := Embedded()
	if err != nil {
		return nil, err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, advisoryLockID); err != nil {
		return nil, fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, advisoryLockID)
	}()
	if _, err := conn.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS aegis_schema_migrations (
			version text PRIMARY KEY,
			checksum text NOT NULL CHECK (checksum ~ '^[a-f0-9]{64}$'),
			applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
		)
	`); err != nil {
		return nil, fmt.Errorf("ensure migration ledger: %w", err)
	}
	applied := make(map[string]string)
	rows, err := conn.QueryContext(ctx, `SELECT version, checksum FROM aegis_schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("read migration ledger: %w", err)
	}
	for rows.Next() {
		var version, checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan migration ledger: %w", err)
		}
		applied[version] = checksum
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate migration ledger: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close migration ledger rows: %w", err)
	}
	known := make(map[string]struct{}, len(all))
	for _, migration := range all {
		known[migration.Version] = struct{}{}
		if old, ok := applied[migration.Version]; ok && old != migration.Checksum {
			return nil, fmt.Errorf("%w: %s", ErrChecksumMismatch, migration.Version)
		}
	}
	for version := range applied {
		if _, ok := known[version]; !ok {
			return nil, fmt.Errorf("database contains unknown migration %q; refusing implicit downgrade", version)
		}
	}
	for _, migration := range all {
		if _, ok := applied[migration.Version]; ok {
			continue
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return nil, fmt.Errorf("begin migration %s: %w", migration.Version, err)
		}
		if _, err := tx.ExecContext(ctx, migration.SQL); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("execute migration %s: %w", migration.Version, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO aegis_schema_migrations (version, checksum) VALUES ($1, $2)`, migration.Version, migration.Checksum); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("record migration %s: %w", migration.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit migration %s: %w", migration.Version, err)
		}
		applied[migration.Version] = migration.Checksum
	}
	for version := range applied {
		if _, ok := known[version]; !ok {
			return nil, fmt.Errorf("database contains unknown migration %q; refusing implicit downgrade", version)
		}
	}
	result := make([]MigrationStatus, 0, len(all))
	for _, migration := range all {
		result = append(result, MigrationStatus{Version: migration.Version, Checksum: migration.Checksum, Applied: applied[migration.Version] == migration.Checksum})
	}
	return result, nil
}
