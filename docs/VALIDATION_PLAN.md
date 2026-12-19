# Validation and experiment plan

## Principles

Each experiment needs a hypothesis, fixture, oracle, expected and measured result, environment, artifact digest and limitations. Preserve failed runs; do not silently retry until green.

## Implemented test themes

- Deterministic path validation and alias/prefix collision rejection.
- Manifest digest stability across input ordering and change sensitivity.
- Rejection of symlinks, Git submodules and Git LFS pointer objects.
- Explicit deny / human approval / allow patch decisions.
- Capability signature, canonical payload, issuer/audience, tenant/repository/base-commit/policy binding, time, operation, path, file-count and byte-limit checks.
- Patch Git object-mode validation; only regular non-symlink file modes are accepted for create/modify.
- Process-local replay rejection.
- PostgreSQL replay adapter contract tests: atomic unique-key UPSERT shape, database-clock expiry guard, conflict rejection, invalid-input rejection and database-error propagation, and bounded expired-nonce cleanup.
- PostgreSQL job lease contract tests: atomic claim, tenant binding, bounded TTL, database-clock expiry, monotonic fencing, stale renew/release rejection and non-deleting release.
- Audit-chain integrity, ordering and anchored-tail checks.
- Tenant-control-plane authorization unit cases: active-grant allow, missing-grant deny, malformed identity/repository rejection before SQL, and database failures propagated rather than treated as authorization success.
- Opt-in PostgreSQL control-plane authorization integration test: valid owner/member + exact grant + read-only consent allows; wrong repository, wrong installation and revoked grant/consent deny.

## Additional GitHub snapshot validation

- Recursive Git tree hash reconstruction against the commit's immutable tree SHA.
- Nested directory SHA mismatch, root tree mutation, missing parent directory, empty directory, .git path, case-insensitive collision and unexpected directory-size rejection.
- Independent Git CLI oracle: create a local bare repository and use git mktree to compare adapter tree reconstruction with Git's object serialization.
- Git blob SHA-1/SHA-256 verification, content substitution, response-size bounds, redirect refusal, invalid token syntax and trusted API origin checks.
- Snapshot tests use local mock HTTP servers and a local temporary Git object database; they do not require customer credentials or execute repository content.

## GitHub App token-provider validation

- Verify App JWT signature, RS256 header, issuer, issue time and expiry.
- Accept numeric App ID and documented Client ID issuer forms; reject malformed issuer strings.
- Accept RSA PKCS#1 and PKCS#8 PEM; reject non-RSA, malformed, concatenated and sub-2048-bit keys.
- Verify repository installation ID and owner account before token minting.
- Inspect token-creation request: exactly one repository, Contents: read, Metadata: read.
- Reject write/extra permissions, repository mismatch, multi-repository response, expired/too-short/overlong token lifetimes and malformed token responses.
- Verify redirects are not followed, response sizes are bounded, secret values are not logged, cache eviction is bounded, and concurrent cache misses coalesce.
- End-to-end mock integration: pass a generated installation token from the App provider into the read-only snapshot client and verify the resulting file content/manifest.
- Live test remains blocked until an App is registered/installed and its issuer, installation ID and RSA PEM are provided through Lightning runtime secrets.

## Required adversarial suites

| Suite | Cases | Acceptance |
|---|---|---|
| Paths/snapshots | traversal, absolute paths, backslashes, DOS devices, case aliases, symlink, submodule, LFS, oversized files | Unsafe or ambiguous input rejected |
| Capabilities | bit flips, malformed token, wrong audience, tenant/repo/base, expiry, future time, long TTL, scope violation, replay across concurrent PostgreSQL connections and service instances | No invalid or out-of-scope capability accepted; exactly one concurrent consume succeeds |
| Patch policy | secrets, workflows, policy dir, dependency manifests, auth/security, migrations, infra, deletion, aggregate limits | Protected denied; sensitive require approval |
| Ledger | mutation, sequence gap, reorder, broken link, invalid digest, checkpoint truncation | Corruption and anchored truncation detected |
| Isolation (not implemented) | filesystem/syscall escape, process tree, DNS rebinding, metadata IP, egress, CPU/memory/disk exhaustion | Worker cannot reach host, secrets or other tenants |
| Evidence (not implemented) | forged result, artifact substitution, stale attestation, policy downgrade | Delivery rejects mismatched evidence |
| Recovery (not implemented) | partial migration, canary regression, retries, restore | RTO/RPO and data invariants met |

## Distributed replay integration gate (Go harness added; Neon run pending)

The migration has been applied to the isolated Neon `aegis-evolve-dev` development database and both tables/constraints/indexes were catalog-verified. Run the real Go integration tests by setting `AEGIS_TEST_DATABASE_URL` to the direct, non-pooler URL and executing `go test -count=1 -run Postgres ./internal/capability ./internal/lease`. The harness opens 16 pinned `database/sql` connections, checks distinct `pg_backend_pid()` values, then exercises concurrent same-JTI consumption and concurrent same-job lease claims; exactly one caller may win each race. Then expire/release and reacquire the job lease; assert the fencing token strictly increases and stale workers cannot renew/release or commit side effects. Open multiple independent connections (and, for a stronger check, multiple processes); release a barrier so all workers consume the same JTI at once. The Neon SQL MCP interface reused the same backend PID across parallel requests, so its initial race-shaped calls are only functional checks and are not counted as independent-connection concurrency evidence. Acceptance: exactly one success, all other calls report already consumed, database errors fail closed, expired rows may be reclaimed only after expiry, and cancellation/deadline is propagated. Repeat with distinct JTIs and under connection interruption. Preserve database version, migration checksum, connection count, trial count and raw test output.

## Statistical discipline

For probabilistic or performance claims, report independent trial count, confidence intervals, hardware/software versions, warm-up, variance and raw artifacts. Zero observed failures in a small sample is not proof of low failure probability. Keep holdout fixtures separate from development tests.

## Baseline commands

```sh
gofmt -w .
go vet ./...
go test ./...
go test -race ./...
go test -run '^$' -fuzz FuzzValidate -fuzztime 10s ./internal/repopath
go test -run '^$' -fuzz FuzzVerify -fuzztime 10s ./internal/capability
go test -run '^$' -fuzz FuzzValidateBranch -fuzztime 10s ./internal/githubsource
go test ./internal/githubapp
```

Fuzzing commands are bounded experiments, not a substitute for a dedicated CI fuzzing budget or independent security review.

## First-customer onboarding gate: Citiviser

Migrations `0002_tenant_control_plane.sql`, `0003_authorization_indexes.sql` and `0004_tenant_integrity.sql` are applied and recorded with checksums in `aegis_schema_migrations`; grant/consent indexes and repository-identity integrity constraints were catalog-verified. Citiviser is registered in the isolated development database as tenant `citiviser`, status `pending`. Catalog/data checks confirm no principal, membership, active repository grant or consent event exists. The live Aegis GitHub App installation and exact one-repository Contents: read + Metadata: read token were verified for `Abhijeetjain4075/Citiviser`. A full read-only snapshot completed for commit `9ed410296f697d8681e8d9ed9501485a65ba5534` (510 files, 9,550,771 bytes; manifest SHA-256 `352c55673bd30b836d1878bc5ba54353db9977e39d9d0235b2c4fd94432b4efd`). Do not activate the tenant until verified owner identity, membership, explicit consent, and server-side grant provisioning exist. See `FIRST_CUSTOMER_PILOT.md`.

The control-plane authorization integration test is opt-in and uses the same direct `AEGIS_TEST_DATABASE_URL`; it creates all fixtures inside a transaction and rolls them back. Run `go test -count=1 -run Postgres ./internal/controlplane ./internal/capability ./internal/lease`. It has not yet been run against Neon because the direct connection secret is not present in the Lightning runtime.
