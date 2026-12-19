// Package controlplane enforces tenant membership and repository consent at
// the server-side authorization boundary. It does not authenticate principals.
package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

var ErrRepositoryAccessDenied = errors.New("repository access denied")

type Principal struct {
	Issuer  string
	Subject string
}

// Repository identifies the exact GitHub repository and installation grant.
type Repository struct {
	TenantID       string
	RepositoryID   string
	Owner          string
	Name           string
	InstallationID int64
}

type rowScanner interface {
	Scan(dest ...any) error
}

type DB interface {
	QueryRowContext(ctx context.Context, query string, args ...any) rowScanner
}

// SQLDB is the standard database/sql interface implemented by *sql.DB.
type SQLDB interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type sqlDBAdapter struct{ db SQLDB }

func (a sqlDBAdapter) QueryRowContext(ctx context.Context, query string, args ...any) rowScanner {
	return a.db.QueryRowContext(ctx, query, args...)
}

type Authorizer struct {
	db DB
}

func NewSQLAuthorizer(db SQLDB) (*Authorizer, error) {
	if db == nil {
		return nil, fmt.Errorf("control-plane database is required")
	}
	return NewAuthorizer(sqlDBAdapter{db: db})
}

func NewAuthorizer(db DB) (*Authorizer, error) {
	if db == nil {
		return nil, fmt.Errorf("control-plane database is required")
	}
	return &Authorizer{db: db}, nil
}

const authorizeRepositorySQL = `
SELECT EXISTS (
    SELECT 1
    FROM aegis_tenants AS t
    JOIN aegis_principals AS p
      ON p.issuer = $1 AND p.subject = $2
    JOIN aegis_tenant_memberships AS m
      ON m.tenant_id = t.tenant_id
     AND m.principal_id = p.principal_id
     AND m.revoked_at IS NULL
    JOIN aegis_repository_grants AS g
      ON g.tenant_id = t.tenant_id
     AND g.provider = 'github'
     AND g.repository_id = $4
     AND lower(g.repository_owner) = lower($5)
     AND lower(g.repository_name) = lower($6)
     AND g.installation_id = $7
     AND g.revoked_at IS NULL
     AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
    WHERE t.tenant_id = $3
      AND t.status = 'active'
      AND m.role IN ('owner', 'admin', 'member', 'auditor')
      AND EXISTS (
          SELECT 1
          FROM aegis_repository_consent_events AS c
          WHERE c.grant_id = g.grant_id
            AND c.tenant_id = g.tenant_id
            AND c.event_type IN ('granted', 'renewed')
            AND c.provider = g.provider
            AND c.repository_id = g.repository_id
            AND lower(c.repository_owner) = lower(g.repository_owner)
            AND lower(c.repository_name) = lower(g.repository_name)
            AND c.installation_id = g.installation_id
            AND c.permission_scope = '{"contents":"read","metadata":"read"}'::jsonb
      )
      AND NOT EXISTS (
          SELECT 1
          FROM aegis_repository_consent_events AS revoked
          WHERE revoked.grant_id = g.grant_id
            AND revoked.event_type = 'revoked'
      )
)
`

// AuthorizeRepository must be called with a Principal produced by a verified
// authentication adapter. Never construct Principal from request headers,
// query parameters, email addresses, or caller-supplied tenant metadata.
func (a *Authorizer) AuthorizeRepository(ctx context.Context, principal Principal, repo Repository) error {
	if a == nil || a.db == nil {
		return fmt.Errorf("control-plane authorizer is not configured")
	}
	if ctx == nil || !validPrincipal(principal) || !validRepository(repo) {
		return ErrRepositoryAccessDenied
	}

	var allowed bool
	if err := a.db.QueryRowContext(
		ctx,
		authorizeRepositorySQL,
		principal.Issuer,
		principal.Subject,
		repo.TenantID,
		repo.RepositoryID,
		repo.Owner,
		repo.Name,
		repo.InstallationID,
	).Scan(&allowed); err != nil {
		return fmt.Errorf("authorize tenant repository: %w", err)
	}
	if !allowed {
		return ErrRepositoryAccessDenied
	}
	return nil
}

func validPrincipal(p Principal) bool {
	return validText(p.Issuer, 256) && validText(p.Subject, 256)
}

func validRepository(r Repository) bool {
	if !validText(r.TenantID, 64) || !validText(r.RepositoryID, 32) ||
		!validText(r.Owner, 39) || !validText(r.Name, 100) || r.InstallationID <= 0 {
		return false
	}
	for _, c := range r.RepositoryID {
		if c < '0' || c > '9' {
			return false
		}
	}
	for i := 0; i < len(r.Owner); i++ {
		if !isGitHubNameChar(r.Owner[i], true) {
			return false
		}
	}
	for i := 0; i < len(r.Name); i++ {
		if !isGitHubNameChar(r.Name[i], false) {
			return false
		}
	}
	return r.Owner[0] != '-' && r.Owner[len(r.Owner)-1] != '-' &&
		r.Name != "." && r.Name != ".." && r.Name[len(r.Name)-1] != '.'
}

func isGitHubNameChar(c byte, owner bool) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '-' {
		return true
	}
	return !owner && (c == '_' || c == '.')
}

func validText(s string, max int) bool {
	return s != "" && len(s) <= max && strings.TrimSpace(s) == s
}
