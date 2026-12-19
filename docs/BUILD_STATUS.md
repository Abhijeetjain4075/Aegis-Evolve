# Build status — Aegis-Evolve security kernel, GitHub snapshot and App token provider

**Snapshot date:** 2026-12-19
**Stage:** M0 foundation and M1 read-only repository acquisition implemented; tenant-control-plane schema and fail-closed repository authorizer added; first customer Citiviser registered as pending
**Version:** 0.2.0-dev

## Implemented

- Conservative cross-platform repository path validation and path-set collision detection.
- Deterministic snapshot manifests with file-content SHA-256 digests, strict Git mode allow-list, size limits, and Git LFS pointer rejection.
- Verification of manifest metadata and recomputation against actual supplied snapshot bytes.
- Patch change classification with file-count/byte limits, Git object-mode checks, protected-path denial, and independent-approval classifications.
- Short-lived Ed25519 capability tokens with canonical payload checks, signer/audience/tenant/repository/base-commit/policy bindings, path and operation scopes, bounded batch checks, a process-local test/reference replay guard, and a PostgreSQL atomic-UPSERT replay guard with request-context propagation and bounded expired-nonce cleanup; PostgreSQL fenced job leases; and the pgx database/sql driver with opt-in multi-connection integration tests.
- PostgreSQL migration for the durable nonce registry and job-lease table. The nonce primary-key conflict and expiry-aware conditional upsert form the cross-instance replay serialization point.
- Tenant-control-plane migration `0002_tenant_control_plane.sql`: schema version/checksum registry, tenants, immutable external principals, tenant memberships, repository grants, append-only consent events and append-only audit events. Applied to the isolated Neon development branch and recorded with the migration file SHA-256. Migration `0003_authorization_indexes.sql` adds indexes for grant/consent lookups; migration `0004_tenant_integrity.sql` adds numeric repository-ID checks, repository identity composite foreign-key integrity, and JSON object validation for audit details. Both are applied and catalog-verified.
- `internal/controlplane.Authorizer`: one server-side SQL authorization query binds verified issuer/subject to active tenant membership, exact repository ID/owner/name/installation, non-expired grant and matching read-only consent evidence; revoked grants and revoked consent events fail closed. This package authorizes but does not authenticate callers.
- PostgreSQL job-lease store with atomic claim, database-clock expiry, bounded lease duration, monotonic fencing tokens, and fenced renew/release operations. Release expires the row instead of deleting it so fencing tokens never reset.
- Separate Neon Aegis development project (`aegis-evolve-dev`, PostgreSQL 17, `aws-ap-southeast-1`) and `development` branch. The replay/lease schema was applied and independently catalog-verified; no production database was changed.
- Opt-in Go integration tests acquire 16 pinned `database/sql` connections, compare backend PIDs to ensure distinct PostgreSQL sessions, and race replay consumption/job claims; they also check fence increment and stale-owner rejection. These tests skip unless `AEGIS_TEST_DATABASE_URL` is configured.
- Hash-chained audit records with sequence, metadata, monotonic timestamp checks, and verification against an externally stored checkpoint.
- Read-only GitHub REST snapshot library: pins one default-branch commit, fetches its recursive tree and blobs by immutable object IDs, reconstructs and verifies root/subtree Git tree SHAs, verifies blob content against Git blob IDs, and creates a SHA-256 manifest.
- GitHub App token provider: RS256 JWT generation with numeric App ID or Client ID issuer, RSA PKCS#1/PKCS#8 key validation, installation/account identity check, one-repository Contents: read + Metadata: read token request, response-scope and expiry validation, redirect refusal, bounded token cache, per-repository singleflight, and compatibility with the newer variable-length stateless installation-token format.
- Runtime secret constructor reads AEGIS_GITHUB_APP_ISSUER, AEGIS_GITHUB_INSTALLATION_ID and AEGIS_GITHUB_APP_PRIVATE_KEY_PEM without logging their values. The configured runtime secrets were used for successful live read-only snapshots of `Abhijeetjain4075/Aegis-Evolve` and `Abhijeetjain4075/Citiviser`; the token provider verified exact one-repository scope and the exact read-only permission set. Secret values are never recorded here.
- End-to-end mock integration test connects the GitHub App token provider directly to the snapshot client; it verifies the JWT signature, least-privilege token scope and retrieved file content.
- CLI commands: version, validate-path, read-only snapshot OWNER REPOSITORY, checksum-verified migrate status/up, and minimal serve. Snapshot command verifies repository identity and manifest, then prints metadata and digest only; source contents are not printed or written to disk. The HTTP service exposes webhook intake and health endpoints only.
- Owner review routing, architecture/threat/validation docs, snapshot trust-model guide, App-credential guide and execution/operations security acceptance gates.
- A least-privilege, SHA-pinned CI workflow is tracked in the GitHub branch. A fresh GitHub-hosted CI run was not observed during this validation pass.

## Local validation evidence

All checks below were executed in the connected Lightning Studio Linux/amd64 CPU container with Go 1.27.4. Both GitHub clients use REST API version 2026-03-10.

- gofmt, git diff --check, go vet ./... passed.
- go test -cover ./... passed.
- go test -json ./...: 125 passing test/subtest events, 0 failures, across 8 packages.
- go test -shuffle=on -count=20 ./... passed for every package.
- CGO_ENABLED=1 CC=gcc go test -race ./... passed for every package.
- Bounded 3-second fuzz sessions passed:
  - path validator: 11,679 executions;
  - capability token parser: 55,358 executions;
  - GitHub branch-ref validator: 15,613 executions.
- Cross-compilation passed for Linux ARM64, Windows AMD64, Windows ARM64 and macOS ARM64.
- CLI smoke tests passed: version, valid path, snapshot metadata summary, invalid selector, bad manifest, missing runtime secrets and expected help exit code.
- GitHub snapshot integration tests use local mock HTTP servers; recursive tree serialization was independently compared with a local bare Git repository using git mktree.
- GitHub App tests use generated RSA keys and local mock HTTP servers; they cover JWT signature/claims, PKCS#1/PKCS#8 keys, issuer formats, installation/account checks, exact repository and permission scope, expiry/refresh, bounded cache, singleflight, redirect refusal, runtime-secret loading, and App-token-to-snapshot integration.
- Local CI workflow YAML parsing passed. Focused source scan found no matching common credential/private-key patterns.

### Statement coverage by package

| Package | Coverage |
|---|---:|
| cmd/aegis | 89.0% |
| internal/capability | 81.0% |
| internal/githubapp | 88.2% |
| internal/githubsource | 84.3% |
| internal/ledger | 76.7% |
| internal/manifest | 81.4% |
| internal/policy | 87.1% |
| internal/repopath | 90.7% |

Coverage is test statement coverage, not semantic completeness, exploit coverage or production assurance.

## Important limits

- These are local development test results, not a GitHub-hosted CI run or independent security assessment.
- The snapshot and App-token components have been tested against local mock HTTP servers and local Git object fixtures. They were exercised against both the installed Aegis-Evolve repository and Citiviser using the real GitHub App installation on 2026-12-19. Citiviser private-repository snapshot acquisition is therefore verified for the recorded immutable commit; this does not establish tenant authorization or permission to execute code.
- The GitHub App provider and installed App were live-verified against both Aegis-Evolve and Citiviser. The Citiviser snapshot completed for commit `9ed410296f697d8681e8d9ed9501485a65ba5534`, 510 files, 9,550,771 bytes and manifest SHA-256 `352c55673bd30b836d1878bc5ba54353db9977e39d9d0235b2c4fd94432b4efd`. This establishes read-only snapshot access and content integrity for that immutable revision, not tenant authorization. Tenant schema and a server-side authorization query exist; identity authentication, owner membership provisioning, explicit consent capture and a live customer grant remain unimplemented.
- The Neon replay/lease and tenant-control-plane schemas are applied and catalog-verified. The Citiviser tenant row exists in `pending` state; database inspection confirms zero principals, memberships and active repository grants. The Aegis App installation and exact read-only token scope are verified for Citiviser, but tenant authorization is still pending. The Go database integration tests have not run against Neon because AEGIS_TEST_DATABASE_URL is not provisioned in the development runtime. A checksum-verified migration runner and minimal HTTP intake service exist locally; the full authenticated tenant control-plane API, identity provider, consent/grant-provisioning workflow and migration 0005 application remain incomplete. No KMS/HSM-backed private-key service/rotation, isolated untrusted-code execution, independent signed evidence attestation, telemetry ingestion, deployment controller or recovery system is implemented.
- The path-based secret deny-list is not a source-content secret scanner.
- The audit hash chain requires an independently stored trusted checkpoint; this package does not provide immutable external storage.
- No customer repository code has been executed by the verification engine.
- See [FIRST_CUSTOMER_PILOT.md](FIRST_CUSTOMER_PILOT.md) for Citiviser onboarding, current state and stop conditions.
- No production merge, release, deployment or customer-data processing is enabled.
- Kaggle GPU resources were not used; this deterministic Go foundation does not require model training.

This is a development evidence record, not a security certification or production-readiness declaration.


## Migration runner (2026-12-19)

A native Go migration runner is implemented under `internal/migrate` and exposed as `aegis migrate status` / `aegis migrate up`. It embeds the checked-in SQL, calculates SHA-256 checksums, rejects drift and unknown future versions before applying changes, serializes migrators with a PostgreSQL advisory lock, and commits each migration body and ledger entry in one transaction. The CLI reads `AEGIS_DATABASE_URL` without printing it. Local unit tests cover embedded migration ordering/checksums and CLI configuration failure. The runner has not yet been executed against Neon from the Go runtime because `AEGIS_DATABASE_URL` is not configured in the connected development environment.


## GitHub webhook intake (2026-12-19)

Implemented a bounded Go HTTP handler for `installation` and `installation_repositories` events. It verifies `X-Hub-Signature-256` with HMAC-SHA256 and constant-time comparison before parsing, requires a delivery ID, caps request bodies at 25,000,000 bytes (matching GitHub's documented 25 MB payload ceiling), normalizes only installation/repository IDs, hashes the raw payload, and persists only normalized metadata (not the raw payload). The SQL store uses a unique GUID delivery ID and verifies that a duplicate ID has identical event/action/installation/current/added/removed repository IDs/selection/digest. The handler bounds concurrency to four in-flight requests and caps normalized repository lists at 10,000 IDs. Migration `0005_github_webhook_inbox.sql` adds the durable inbox. Unit tests cover signatures, malformed/ambiguous payloads, deduplication, delivery-ID reuse, method/content type and persistence failure. The handler is mounted in the local minimal Go HTTP service but is not deployed. The webhook secret is not provisioned, migration 0005 is not yet applied through the Go runner, and no asynchronous reconciler/worker exists; therefore webhook-driven suspension/revocation is not operational.


## Native HTTP intake service (2026-12-19)

A minimal Go HTTP service is now available through `aegis serve`. It mounts the signed GitHub webhook endpoint and database/schema-aware readiness plus dependency-independent liveness endpoints. Transport timeouts, maximum header bytes, bounded webhook request concurrency, graceful shutdown, and environment-only DB/webhook secret configuration are implemented. It does not auto-run migrations. It is not yet a customer-facing tenant API: there are no OIDC routes, consent routes, webhook reconciliation workers, periodic reconciliation, metrics/tracing, deployment manifests, or HTTPS ingress. The listener defaults to loopback; a public deployment must place it behind a trusted HTTPS ingress and configure network policy.


## Current production blockers

- `AEGIS_TEST_DATABASE_URL` is absent. Live PostgreSQL tests for migrations, webhook inbox, tenant authorization, replay protection and lease fencing are all skipped.
- Migration 0005 has not been applied; the webhook inbox schema is therefore not present in Neon. The migration runner itself has only local tests, not a live PostgreSQL execution.
- The GitHub webhook handler and minimal HTTP service compile and pass local tests, but no production listener, TLS ingress, webhook secret, durable queue worker, reconciliation, dead-letter handling, or alerting is configured.
- No OIDC provider has been selected/configured. There is no verified identity adapter, browser session, GitHub user-authorization callback, tenant-owner membership flow or consent/grant transaction. Citiviser remains pending.
- The shared Lightning Studio environment is not an approved execution sandbox. No customer code execution, CI job execution on behalf of tenants, or agent-run arbitrary shell is enabled.
- No production deployment, secret manager, monitoring/SLO, incident response, backup/restore drill, load/soak test, penetration test, independent security review or release approval has been completed.

## Final local validation refresh (2026-12-19)

After the migration runner, webhook intake, minimal HTTP service and gate matrix changes, the final local run passed: `gofmt` check; `go test -count=1 ./...`; `go vet ./...`; `CGO_ENABLED=1 CC=/usr/bin/gcc go test -race -count=1 ./...`; `go test -shuffle=on -count=5 ./...`; native CLI build; `go mod verify`; `go mod tidy -diff`; and `git diff --check`. The targeted PostgreSQL integration test run explicitly skipped all five database suites because `AEGIS_TEST_DATABASE_URL` is absent. No live Go-runtime PostgreSQL integration or concurrency claim is made.

The runtime capability probe found `/dev/kvm` absent; rootless Bubblewrap namespace isolation passed a harmless `true` probe; Docker daemon reports cgroup v2 and built-in seccomp, but there are no local images, the current Studio process cannot write the cgroup hierarchy, and no pinned worker image/profile or adversarial sandbox test exists. This does not satisfy the Aegis customer-code execution isolation gate. No customer code was executed.
