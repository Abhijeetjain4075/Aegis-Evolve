package controlplane

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresRepositoryAuthorization(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AEGIS_TEST_DATABASE_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	unique := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantID := "it-" + unique
	principalID := "integration:" + unique
	issuer := "https://integration.aegis.invalid"
	subject := unique
	repositoryID := unique
	installationID := time.Now().UnixNano()

	if _, err := tx.ExecContext(ctx,
		"INSERT INTO aegis_tenants(tenant_id, display_name, status) VALUES ($1, $2, 'active')",
		tenantID, "Aegis authorization integration test"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO aegis_principals(principal_id, issuer, subject) VALUES ($1, $2, $3)",
		principalID, issuer, subject); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO aegis_tenant_memberships(tenant_id, principal_id, role) VALUES ($1, $2, 'owner')",
		tenantID, principalID); err != nil {
		t.Fatal(err)
	}

	var grantID string
	grantSQL := "INSERT INTO aegis_repository_grants " +
		"(tenant_id, repository_id, repository_owner, repository_name, installation_id, granted_by, consent_version) " +
		"VALUES ($1, $2, 'integration-owner', 'integration-repo', $3, $4, 'test-v1') RETURNING grant_id::text"
	if err := tx.QueryRowContext(ctx, grantSQL, tenantID, repositoryID, installationID, principalID).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	consentSQL := "INSERT INTO aegis_repository_consent_events " +
		"(grant_id, tenant_id, actor_principal, event_type, provider, repository_id, repository_owner, " +
		"repository_name, installation_id, permission_scope, consent_version, request_id) " +
		"VALUES ($1::uuid, $2, $3, 'granted', 'github', $4, 'integration-owner', 'integration-repo', " +
		"$5, '{\"contents\":\"read\",\"metadata\":\"read\"}'::jsonb, 'test-v1', $6)"
	if _, err := tx.ExecContext(ctx, consentSQL, grantID, tenantID, principalID, repositoryID, installationID, "it-request-"+unique); err != nil {
		t.Fatal(err)
	}

	authorizer, err := NewSQLAuthorizer(tx)
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{Issuer: issuer, Subject: subject}
	repository := Repository{
		TenantID: tenantID, RepositoryID: repositoryID,
		Owner: "integration-owner", Name: "integration-repo",
		InstallationID: installationID,
	}
	if err := authorizer.AuthorizeRepository(ctx, principal, repository); err != nil {
		t.Fatalf("valid grant denied: %v", err)
	}

	wrongRepo := repository
	wrongRepo.RepositoryID = repositoryID + "9"
	if err := authorizer.AuthorizeRepository(ctx, principal, wrongRepo); err != ErrRepositoryAccessDenied {
		t.Fatalf("wrong repository error = %v, want ErrRepositoryAccessDenied", err)
	}

	wrongInstallation := repository
	wrongInstallation.InstallationID++
	if err := authorizer.AuthorizeRepository(ctx, principal, wrongInstallation); err != ErrRepositoryAccessDenied {
		t.Fatalf("wrong installation error = %v, want ErrRepositoryAccessDenied", err)
	}

	if _, err := tx.ExecContext(ctx,
		"UPDATE aegis_repository_grants SET revoked_at = clock_timestamp() WHERE grant_id = $1::uuid",
		grantID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO aegis_repository_consent_events "+
			"(grant_id, tenant_id, actor_principal, event_type, provider, repository_id, "+
			"repository_owner, repository_name, installation_id, permission_scope, consent_version, request_id) "+
			"VALUES ($1::uuid, $2, $3, 'revoked', 'github', $4, 'integration-owner', 'integration-repo', "+
			"$5, '{\"contents\":\"read\",\"metadata\":\"read\"}'::jsonb, 'test-v1', $6)",
		grantID, tenantID, principalID, repositoryID, installationID, "it-revoke-"+unique); err != nil {
		t.Fatal(err)
	}
	if err := authorizer.AuthorizeRepository(ctx, principal, repository); err != ErrRepositoryAccessDenied {
		t.Fatalf("revoked grant error = %v, want ErrRepositoryAccessDenied", err)
	}
}
