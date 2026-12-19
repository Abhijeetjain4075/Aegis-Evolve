# Aegis-Evolve production gate matrix

Last evidence refresh: 2026-12-19. This matrix is the release source of truth. `PASS` means the stated gate has direct evidence; `PARTIAL` means code or schema exists but the end-to-end control is not proven; `BLOCKED` means a required dependency or security boundary is missing. No aggregate score can override a blocking gate.

| Gate | State | Evidence / blocker |
|---|---|---|
| GitHub App installation for Citiviser | PASS | Live repository installation check succeeded. Installation token was restricted to exactly Citiviser with Contents: read and Metadata: read. |
| First Citiviser repository snapshot | PASS | Commit `9ed410296f697d8681e8d9ed9501485a65ba5534`; 510 files; 9,550,771 bytes; Git tree/blob verification; manifest SHA-256 `352c55673bd30b836d1878bc5ba54353db9977e39d9d0235b2c4fd94432b4efd`. |
| Local Go formatting, unit tests, vet, race, shuffle and build | PASS | Latest local full-suite run passed. See this turn's validation record in `docs/BUILD_STATUS.md`. |
| Module integrity | PASS | `go mod verify` and `go mod tidy -diff` passed. |
| Native PostgreSQL migration runner | PARTIAL | Embedded checksums, sequence validation, advisory lock, transactional apply and CLI exist; no Go-runtime Neon execution because `AEGIS_DATABASE_URL` is not configured. |
| Neon migration ledger 0002–0004 | PASS | Read-only Neon query confirmed stored checksums match checked-in migration files. |
| Neon migration 0005 webhook inbox | BLOCKED | Not applied. Must be applied through `aegis migrate up` against the isolated development branch after configuring a direct DSN. |
| PostgreSQL integration tests | BLOCKED | Migration, webhook inbox, control-plane authorization, replay and lease tests all skip because `AEGIS_TEST_DATABASE_URL` is absent. No multi-session race claim is made. |
| OIDC identity provider | BLOCKED | Provider, issuer, client registration, redirect URI and secret storage are not selected/configured. |
| GitHub user authorization and identity linking | BLOCKED | No OAuth callback, one-time state store, GitHub user identity verification or role/authority proof is implemented. |
| Tenant owner consent and grant provisioning | PARTIAL | Schema and fail-closed SQL authorizer exist. No authenticated consent UI/API or atomic activation transaction exists. Citiviser tenant remains `pending` with no principal, membership, consent or active grant. |
| Webhook signature verification and intake | PARTIAL | Local handler and tests exist; it verifies HMAC-SHA256, bounds body/concurrency, normalizes event data and deduplicates delivery IDs. Not deployed; schema 0005 not applied; no worker/reconciliation. |
| Native HTTP service | PARTIAL | `aegis serve` exposes webhook, liveness and readiness only. No authenticated tenant API. Not deployed; no HTTPS ingress/network policy configured. |
| Repository execution isolation | BLOCKED | `/dev/kvm` absent. Bubblewrap namespace isolation passed a harmless `true` probe; Docker daemon reports cgroup v2 and built-in seccomp, but no local images are present, the current Studio process cannot write the cgroup hierarchy, and no pinned worker image/profile, adversarial sandbox test suite, independent sandbox review or production worker boundary exists. No customer code may execute here. |
| PR/branch write operations | BLOCKED BY DESIGN | GitHub App remains read-only. No write scopes or automatic merge/deploy path are enabled. |
| Durable audit publication | PARTIAL | Hash-chain ledger primitives and schema exist; no production append-only writer, external checkpoint publisher, retention controls or independent verification service. |
| Observability and incident response | BLOCKED | No production metrics/traces/alerts, SLOs, on-call owner, incident runbooks or tested alert routing. |
| Backup/restore and disaster recovery | BLOCKED | No documented production RPO/RTO, automated backups, restore drill or recovery evidence. |
| Supply-chain/security scanning | PARTIAL | `go mod verify` passed. `govulncheck`, `gitleaks` and `trivy` are unavailable in the current runtime; no SBOM, image scan or independent penetration test evidence. |
| Deployment and post-deployment health | BLOCKED | No production deployment, ingress, secret manager wiring, rollback plan or observed production health. |
| Independent security/release approval | BLOCKED | No independent security review or human release sign-off recorded. |

## Current safe operating envelope

Aegis may perform only read-only GitHub snapshot acquisition and local analysis of the verified snapshot. Tenant activation, customer-code execution, writes to GitHub, pull requests, merges, deployments and access to Citiviser production data are not enabled.

## Required sequence to close gates

1. Configure a direct, non-pooler Neon development connection in the Lightning Studio secret environment as `AEGIS_DATABASE_URL` and `AEGIS_TEST_DATABASE_URL`; never paste it into chat or commit it. Configure `AEGIS_TEST_DATABASE_ALLOW_MIGRATIONS=1` only when intentionally running additive migrations on the isolated `aegis-evolve-dev` development database.
2. Run `aegis migrate status`, review the complete pending list and checksums, then run `aegis migrate up` against the development branch. Verify migration 0005 and the ledger from a fresh database connection.
3. Run all PostgreSQL integration tests and capture evidence of distinct backend sessions, unique constraints, atomic webhook deduplication, replay races, lease fencing and tenant authorization.
4. Select an OIDC provider and configure issuer/client/redirect/secret storage. Implement and test state/nonce/PKCE, callback validation, sessions, CSRF, logout and immutable `(issuer, subject)` principal mapping.
5. Implement GitHub user authorization callback and verify installer identity, installation ownership and exact repository permissions before showing repository choices.
6. Implement explicit consent and transactional tenant membership/grant activation; keep Citiviser pending until the verified owner completes the flow.
7. Deploy webhook ingress with a secret manager, apply 0005, implement durable worker/outbox/retry/dead-letter and periodic authoritative reconciliation. Test installation deletion/suspension and repository removal.
8. Build a separately hosted, least-privilege execution worker with pinned images, seccomp, cgroup resource limits, no network by default, immutable workspace boundaries and adversarial sandbox tests. Do not use this shared Studio host for tenant code.
9. Add durable audit publication, metrics/traces/alerts, backup/restore drills, load/soak/fault-injection tests, SBOM/vulnerability scanning, penetration review, deployment rollback and independent security sign-off.
10. Only after all release blockers are closed: deploy to production, run post-deploy synthetic checks, verify tenant isolation and revocation, and record human release approval.

## Production decision

**NOT PRODUCTION READY.** The repository snapshot and local engineering gates are verified, but identity, tenant activation, live PostgreSQL integration, isolated execution, operational resilience, deployment and independent sign-off remain blocking.
