# First-customer pilot: Citiviser

## Pilot identity

- Tenant ID: `citiviser`
- Display name: `Citiviser`
- Tenant state: `pending`
- Intended repository: `Abhijeetjain4075/Citiviser`
- GitHub repository ID observed through the linked GitHub account: `1169036691`
- Default branch: `main`
- Intended Aegis permission scope: `contents: read`, `metadata: read`
- Aegis Neon project: `aegis-evolve-dev`
- Database branch: `development`
- Database: `aegis`

Citiviser is the first pilot tenant, not an authorization exception. It must pass the same identity, consent, repository binding, policy, isolation and evidence gates as every later tenant.

## Verified state as of 2026-12-19

- The tenant row exists in the isolated development database and is `pending`.
- No principal is registered for this tenant.
- No tenant membership exists.
- No active repository grant exists.
- No consent event exists.
- The tenant cannot pass the new server-side repository authorization query.
- The Aegis GitHub App passed the live repository-installation check, minted a token restricted to exactly `Abhijeetjain4075/Citiviser` with exactly `contents: read` and `metadata: read`, and completed a full read-only snapshot with Git tree/blob verification and SHA-256 manifest generation.
- Verified snapshot: default branch `main`; commit `9ed410296f697d8681e8d9ed9501485a65ba5534`; tree `fa250b9fdbd5c6a888436325629739f5ff224518`; 510 regular files; 9,550,771 content bytes; manifest SHA-256 `352c55673bd30b836d1878bc5ba54353db9977e39d9d0235b2c4fd94432b4efd`.
- The same Aegis App previously completed a read-only snapshot against `Abhijeetjain4075/Aegis-Evolve`. That does not grant access to Citiviser.

The GitHub account connector and the Aegis GitHub App are separate principals. The latter has now independently passed the repository-installation and tree-metadata read checks for Citiviser.

## Required customer onboarding sequence

1. **Install/select the repository in the Aegis GitHub App installation.** Completed for Citiviser. The installation remains restricted to selected repositories; do not select all repositories. Contents and Metadata remain read-only. Do not grant Contents write, pull-request write, administration, Actions, secrets, or deployment permissions.
2. **Verify the installation boundary.** Completed in the live snapshot path: Aegis called GitHub's repository installation endpoint, verified the configured installation ID and account owner, minted a token scoped to exactly this repository, and validated the exact read-only permission set.
3. **Authenticate the customer owner.** A production identity adapter must validate a signed identity-provider response and map immutable issuer/subject claims to an Aegis principal. Email addresses and caller-supplied tenant IDs are not identity proofs.
4. **Record explicit consent.** An authenticated tenant owner must consent to the exact repository ID, owner/name, installation ID, read-only permission scope, consent version, retention policy and pilot purpose. Grant and consent-event creation must occur in one database transaction.
5. **Activate the tenant only after verification.** The tenant moves from `pending` to `active` only after the principal, owner membership, repository installation, grant and append-only consent event are committed and independently re-read.
6. **Run shadow-mode validation.** Initial metadata and immutable snapshot inspection is complete. Continue with analysis-only workflows after tenant identity, membership and consent are implemented. Do not execute repository code, read production secrets, modify branches, open pull requests, merge, deploy, or access Citiviser's production database.
7. **Prove revocation and isolation.** Revoke the grant and membership, verify subsequent requests fail closed, and run cross-tenant negative tests before considering any broader pilot.

## Current implementation boundary

- Migration `0002_tenant_control_plane.sql` creates tenant, principal, membership, repository-grant, append-only consent-event and append-only audit tables.
- Migration `0003_authorization_indexes.sql` adds indexes used by exact grant and consent checks.
- Migration `0004_tenant_integrity.sql` enforces numeric GitHub repository IDs and a composite foreign key tying each consent event to the exact grant identity.
- All three migrations are applied to the isolated Neon development branch and recorded with their SHA-256 checksums in `aegis_schema_migrations`.
- `internal/controlplane.Authorizer` checks active tenant status, authenticated principal mapping, non-revoked membership, exact repository ID/owner/name/installation binding, active grant expiry, and matching read-only consent evidence in one server-side SQL query.
- The authorizer accepts a principal value but does not authenticate it. It must only receive a principal produced by a verified authentication adapter.
- Database authorization integration tests are opt-in through `AEGIS_TEST_DATABASE_URL` and have not yet run against Neon.
- A minimal native Go HTTP intake service exists with webhook and health endpoints. The authenticated tenant control-plane API, production identity provider, grant-provisioning workflow, isolated worker runtime, and review-only delivery controller are not yet implemented.

## Pilot stop conditions

Do not activate Citiviser or process its source if any of these remain true:

- Aegis GitHub App installation verification or exact repository-scoped read-only token validation fails.
- The caller principal is not produced by a verified authentication adapter.
- Tenant membership or repository consent is missing, expired or revoked.
- Repository ID, owner/name, installation ID or permission scope differs from the stored grant.
- Database authorization is unavailable or errors; fail closed.
- Repository code would execute on the shared Lightning host. The current host has not been demonstrated to provide the required hostile-code isolation.
- Audit records cannot be written and verified, or evidence cannot be bound to immutable source and policy digests.

## First pilot success criteria

1. Exactly one active tenant: Citiviser (not yet met; tenant remains pending).
2. Exactly one granted customer repository: `Abhijeetjain4075/Citiviser`.
3. Aegis App token scope is read-only and restricted to that repository (verified).
4. Valid owner identity and explicit consent are durably recorded.
5. Same-tenant authorized reads succeed; wrong tenant, wrong principal, wrong repository ID, wrong installation, expired grant, revoked membership and revoked grant all fail closed.
6. Snapshot manifests are reproducible and bound to immutable Git commit/tree/blob IDs (first live snapshot verified; repeatability check remains).
7. No repository code executes until a separately reviewed microVM or equivalent sandbox is available.
8. No write, merge, deployment or production data access is enabled during the first pilot.
