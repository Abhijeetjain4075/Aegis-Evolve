package controlplane

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeRow struct {
	allowed bool
	err     error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != 1 {
		return errors.New("unexpected scan shape")
	}
	value, ok := dest[0].(*bool)
	if !ok {
		return errors.New("unexpected scan destination")
	}
	*value = r.allowed
	return nil
}

type fakeDB struct {
	allowed bool
	err     error
	calls   int
	query   string
	args    []any
}

func (db *fakeDB) QueryRowContext(_ context.Context, query string, args ...any) rowScanner {
	db.calls++
	db.query = query
	db.args = append([]any(nil), args...)
	return fakeRow{allowed: db.allowed, err: db.err}
}

func validFixture() (Principal, Repository) {
	return Principal{Issuer: "https://github.com", Subject: "263889047"},
		Repository{
			TenantID:       "citiviser",
			RepositoryID:   "1169036691",
			Owner:          "Abhijeetjain4075",
			Name:           "Citiviser",
			InstallationID: 194737205,
		}
}

func TestAuthorizeRepositoryAllowsVerifiedActiveGrant(t *testing.T) {
	db := &fakeDB{allowed: true}
	authorizer, err := NewAuthorizer(db)
	if err != nil {
		t.Fatal(err)
	}
	principal, repo := validFixture()
	if err := authorizer.AuthorizeRepository(context.Background(), principal, repo); err != nil {
		t.Fatalf("AuthorizeRepository() error = %v", err)
	}
	if db.calls != 1 {
		t.Fatalf("query calls = %d, want 1", db.calls)
	}
	if len(db.args) != 7 || db.args[0] != principal.Issuer || db.args[1] != principal.Subject ||
		db.args[2] != repo.TenantID || db.args[3] != repo.RepositoryID ||
		db.args[4] != repo.Owner || db.args[5] != repo.Name || db.args[6] != repo.InstallationID {
		t.Fatalf("authorization query arguments are not bound to the expected identity/repository: %#v", db.args)
	}
	for _, required := range []string{
		"t.status = 'active'", "m.revoked_at IS NULL", "g.repository_id = $4",
		"g.installation_id = $7", "c.permission_scope", "revoked.event_type = 'revoked'",
	} {
		if !strings.Contains(db.query, required) {
			t.Errorf("authorization query is missing invariant %q", required)
		}
	}
}

func TestAuthorizeRepositoryDeniesMissingGrant(t *testing.T) {
	db := &fakeDB{allowed: false}
	authorizer, _ := NewAuthorizer(db)
	principal, repo := validFixture()
	if err := authorizer.AuthorizeRepository(context.Background(), principal, repo); !errors.Is(err, ErrRepositoryAccessDenied) {
		t.Fatalf("AuthorizeRepository() error = %v, want access denied", err)
	}
}

func TestAuthorizeRepositoryRejectsUntrustedOrMalformedInputBeforeQuery(t *testing.T) {
	principal, validRepo := validFixture()
	tests := []struct {
		name      string
		principal Principal
		repo      Repository
	}{
		{name: "missing principal", repo: validRepo},
		{name: "repository id is not numeric", principal: principal, repo: Repository{TenantID: "citiviser", RepositoryID: "repo-1", Owner: "AbhijeetJain4075", Name: "Citiviser", InstallationID: 194737205}},
		{name: "invalid owner", principal: principal, repo: Repository{TenantID: "citiviser", RepositoryID: "1169036691", Owner: "-owner", Name: "Citiviser", InstallationID: 194737205}},
		{name: "missing installation", principal: principal, repo: Repository{TenantID: "citiviser", RepositoryID: "1169036691", Owner: "AbhijeetJain4075", Name: "Citiviser", InstallationID: 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := &fakeDB{allowed: true}
			authorizer, _ := NewAuthorizer(db)
			if err := authorizer.AuthorizeRepository(context.Background(), tt.principal, tt.repo); !errors.Is(err, ErrRepositoryAccessDenied) {
				t.Fatalf("AuthorizeRepository() error = %v, want access denied", err)
			}
			if db.calls != 0 {
				t.Fatalf("database called %d times for invalid input", db.calls)
			}
		})
	}
}

func TestAuthorizeRepositoryPropagatesDatabaseFailure(t *testing.T) {
	db := &fakeDB{err: errors.New("database unavailable")}
	authorizer, _ := NewAuthorizer(db)
	principal, repo := validFixture()
	if err := authorizer.AuthorizeRepository(context.Background(), principal, repo); err == nil || errors.Is(err, ErrRepositoryAccessDenied) {
		t.Fatalf("AuthorizeRepository() error = %v, want infrastructure error", err)
	}
}
