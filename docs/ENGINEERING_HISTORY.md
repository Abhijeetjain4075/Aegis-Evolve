# Aegis-Evolve — complete engineering history and handover

**Evidence cut-off:** 2026-12-19
**Repository:** `AbhijeetJain4075/Aegis-Evolve`
**Working branch:** `feat/secure-core-foundation`
**Working directory:** `/home/zeus/content/aegis-evolve-work`
**Purpose:** Chronological record of the work represented by the repository history and the current local engineering changes. This is an implementation/evidence record, not a production-readiness certificate.

---

## 1. Executive summary

Aegis-Evolve is being built as a controlled software-change platform. It is intended to inspect immutable repository snapshots, propose bounded changes, verify them in isolated environments, and deliver reviewable GitHub changes with an auditable evidence trail. The proposing model is not the authority for identity, authorization, policy, verification, merge or deployment.

The work has progressed from an initial repository placeholder to a Go security-kernel foundation, immutable GitHub snapshot acquisition, a least-privilege GitHub App token provider, PostgreSQL-backed replay and lease primitives, a tenant authorization schema/query, checksum-controlled migrations, signed webhook intake, and a minimal native Go HTTP service.

**Current release decision: NOT PRODUCTION READY.** The code and local validation are materially more complete than the first prototype, but the trusted identity and owner-consent flow, live PostgreSQL Go integration run, webhook processing/reconciliation, isolated customer-code execution, durable audit publication, operational controls, deployment and independent security sign-off remain open.

The first intended customer is Citiviser. Its repository was successfully read through the Aegis GitHub App using an exact one-repository, read-only token and a complete immutable snapshot. The corresponding Aegis tenant remains `pending`; repository read access is not equivalent to tenant activation or owner consent.

## 2. Project principles and non-goals

### Core principles
- One canonical owner for each authorization decision and external side effect.
- The agent may propose; independent controls decide what may execute and ship.
- Least privilege: the GitHub App remains read-only for the current milestone.
- Immutable source identity: repository ID, commit, Git tree/blob object IDs and content manifest.
- Fail closed on missing identity, membership, consent, grant, database state or verification.
- Treat repository content, model output, package scripts, tests and tool results as untrusted.
- Preserve evidence, failed runs, diffs and user data; do not silently clean up or overwrite.
- Separate identity, authorization, policy, execution, verification, delivery and release.
- No production data, untrusted customer-code execution, automatic PR merge or deployment in the current operating envelope.

### Architecture decision
The application/control-plane backend remains native Go. Neon is managed PostgreSQL persistence only; it is not the Aegis application backend, identity provider or worker runtime.

## 3. Chronological repository history

The following commits are the observed repository history on the current branch, in chronological order.

| Date | Commit | Work recorded |
|---|---|---|
| 2026-12-18 | `74f3dcc` — Initial commit | Created the repository with the initial README placeholder. |
| 2026-12-18 | `68e0fd8` — `feat: establish Aegis-Evolve secure core foundation` | Added Go project structure, CLI baseline, security documentation, path validation, manifests, patch policy, Ed25519 capabilities and hash-chained ledger with tests. |
| 2026-12-18 | `fc367b1` — `feat: add verified read-only GitHub snapshots` | Added GitHub repository snapshot acquisition, immutable commit pinning, Git tree/blob verification, content manifest and extensive mock/local-Git tests. |
| 2026-12-18 | `93cc98e` — `feat: add least-privilege GitHub App token provider` | Added GitHub App JWT signing and installation-token acquisition, exact repository/read-only permission validation, bounded cache, and provider tests. |
| 2026-12-18 | `ef1a62b` — `feat: add read-only snapshot CLI` | Added the `aegis snapshot OWNER REPOSITORY` CLI workflow and command tests/documentation. |
| 2026-12-18 | `0b447da` — `test: support stateless GitHub installation tokens` | Updated token validation/tests for variable-length printable installation tokens rather than assuming a historical fixed token shape. |
| 2026-12-19 | `d93cac1` — `ci: add least-privilege pinned Go validation workflow` | Added GitHub Actions CI with pinned checkout/setup actions, read-only repository permissions, formatting, vet, race tests and build. |
| 2026-12-19 | `651e138` — `fix(githubapp): accept flattened private key PEM` | Fixed PEM parsing when the secret provider stores the RSA PEM as a flattened single-line value; added regression tests. This is the previously pushed HEAD at the start of this work session. |

The work described in later sections also exists in the current working tree as local changes at the evidence cut-off. Its commit/push status is determined by the Git history and release record, not by this document.

## 4. Security-kernel foundation

### Repository path validation — `internal/repopath`
- Validates repository-relative paths and rejects unsafe/ambiguous forms.
- Protects against traversal, absolute paths, separator aliases, reserved names and path collisions.
- Tests cover invalid paths and collision behavior.

### Content-addressed manifests — `internal/manifest`
- Builds deterministic manifests from repository files and content.
- Verifies content digests and stable ordering.
- Rejects unsupported or unsafe Git file modes and relevant snapshot hazards, including symlink/submodule/LFS-pointer cases in the snapshot validation path.
- Binds the manifest to repository/snapshot identity.

### Patch-risk policy — `internal/policy`
- Classifies patch changes into deny, approval-required and eligible categories.
- Enforces protected-path and aggregate change limits.
- Is a policy primitive, not a complete signed policy compiler or independent approval service.

### Scoped capabilities — `internal/capability`
- Implements Ed25519-signed, short-lived capability claims.
- Binds claims to issuer, tenant, repository, base commit, policy, operation and path/change constraints.
- Verifies signature, canonical payload, scope and time constraints.
- Includes process-local replay protection for tests/reference use and a PostgreSQL-backed atomic replay guard for distributed consumption.

### Audit ledger — `internal/ledger`
- Implements hash-chained audit records and verification of ordering/linkage.
- Supports comparison against a trusted checkpoint.
- A hash chain alone does not prevent a privileged database owner from deleting or rewriting the tail; independent external checkpoint publication and immutable retention remain required.

## 5. GitHub snapshot and App authentication

### Read-only snapshot adapter — `internal/githubsource`
- Resolves repository metadata and default branch.
- Pins subsequent reads to immutable commit/tree/blob object IDs.
- Reconstructs and verifies Git tree objects against the commit tree SHA.
- Downloads blobs by immutable object ID and recomputes Git blob object IDs.
- Enforces bounded response/tree/file/byte limits and validates a SHA-256 content manifest.
- Refuses unsafe redirects and validates trusted API origin.
- Does not write to GitHub or execute repository code.

### GitHub App token provider — `internal/githubapp`
- Creates short-lived RS256 App JWTs.
- Supports RSA PKCS#1 and PKCS#8 PEM with a minimum 2048-bit modulus.
- Verifies requested repository installation and owner before token minting.
- Requests a token for exactly one repository and only Contents: read plus Metadata: read.
- Validates returned repository set, permission map, token syntax and expiry.
- Uses bounded in-memory token caching and coalesces concurrent cache misses.
- Does not provide human identity, tenant consent or repository-owner authorization.
- The flattened PEM regression was fixed in commit `651e138`; secret material must remain in runtime secret storage.

### Live Citiviser snapshot evidence
The Aegis GitHub App was installed/configured for selected repositories and successfully completed a read-only snapshot of `Abhijeetjain4075/Citiviser`.

- Repository: `Abhijeetjain4075/Citiviser`
- Repository ID observed: `1169036691`
- Default branch: `main`
- Commit: `9ed410296f697d8681e8d9ed9501485a65ba5534`
- Tree: `fa250b9fdbd5c6a888436325629739f5ff224518`
- Regular files: 510
- Content bytes: 9,550,771
- Manifest SHA-256: `352c55673bd30b836d1878bc5ba54353db9977e39d9d0235b2c4fd94432b4efd`
- App token scope: exactly Citiviser; Contents: read; Metadata: read.

This proves the observed repository read path and snapshot integrity for that point-in-time commit. It does not prove a human user's tenant ownership, consent, production authorization or permission to write. A later repeat snapshot attempt did not complete and is not counted as a second verification.

## 6. PostgreSQL persistence and concurrency primitives

### Development database
A separate Aegis development-only Neon project was created; Citiviser's Supabase project was not reused.

- Project: `aegis-evolve-dev`
- Project ID: `proud-glade-38536369`
- Region: `aws-ap-southeast-1` (Singapore)
- PostgreSQL: 17
- Branch: `development`
- Database: `aegis`
- Role: `aegis_owner`
- Autoscaling configured with 0.25 CU minimum/maximum; suspend after 0 seconds; 6-hour history retention.

The separate project is development infrastructure. No production database is configured or authorized by this work.

### PostgreSQL replay guard
- `internal/capability/sql_replay.go` implements an atomic PostgreSQL `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE` nonce-consumption path.
- Database uniqueness is the cross-instance serialization point.
- Context-aware APIs propagate cancellation/deadlines.
- Expired nonce cleanup is bounded.
- Contract tests validate SQL shape, input handling, conflicts and database error propagation.
- Integration tests pin 16 independent database/sql connections and check distinct PostgreSQL backend PIDs before contention tests.

### PostgreSQL fenced leases
- `internal/lease/postgres.go` implements PostgreSQL-backed lease acquisition/renewal/release.
- Uses database-server time and monotonically increasing fencing tokens.
- Released rows are retained so fencing counters cannot reset.
- Stale owners cannot renew or release a newer lease.
- Integration tests use pinned independent sessions and verify fencing behavior.

### Tenant control-plane schema and authorization
- `0002_tenant_control_plane.sql`: tenant, principal, membership, repository grant, append-only consent-event and audit schema.
- `0003_authorization_indexes.sql`: supporting grant/consent lookup indexes.
- `0004_tenant_integrity.sql`: numeric GitHub repository ID checks, repository identity constraints, exact composite consent-to-grant identity binding, and audit JSON-object validation.
- `internal/controlplane/authorize.go`: fail-closed server-side SQL authorization checking active tenant, immutable issuer/subject principal, active membership, exact repository ID/owner/name/installation binding, grant expiry and matching non-revoked read-only consent evidence.
- The authorizer does not authenticate the caller; it must receive a principal from a trusted identity adapter.
- Unit tests cover positive/negative authorization and DB failure behavior. PostgreSQL integration tests are opt-in and have not run against Neon because the direct test DSN is not configured in the Lightning runtime.

### Observed database state at evidence cut-off
- Migrations 0002–0004 are applied and their recorded SHA-256 checksums were checked against the repository files.
- Tenant `citiviser` exists in `pending` state.
- No Citiviser principal, membership, consent event or active repository grant exists.
- Migration 0005 and its webhook inbox table are absent.
- No tenant activation has been performed.

## 7. Migration runner, webhook intake and Go HTTP service

### Migration runner — `internal/migrate`
- Loads embedded SQL migrations.
- Validates ordered migration versions and sequence continuity.
- Computes and checks SHA-256 checksums; rejects drift/unknown versions.
- Uses a PostgreSQL advisory lock.
- Applies each migration and records its ledger entry transactionally.
- Exposes CLI commands `aegis migrate status` and `aegis migrate up`.
- Migration 0001 predates the ledger; the runner is designed to re-apply it idempotently before recording it.
- Unit tests exist. The Go migration runner has not yet been exercised against Neon.

### GitHub webhook inbox — `internal/githubwebhook`
- Verifies `X-Hub-Signature-256` HMAC-SHA256 using constant-time comparison.
- Validates delivery GUID, supported event/action, installation ID and repository IDs.
- Supports installation lifecycle and installation-repository add/remove events.
- Preserves current, added and removed repository ID sets separately and captures repository-selection mode.
- Bounds request body to 25,000,000 bytes, concurrent requests to four, and normalized repository arrays to 10,000 IDs.
- Stores normalized metadata/digest rather than raw webhook bodies.
- Deduplicates delivery IDs and detects a duplicate delivery ID with conflicting event content.
- `0005_github_webhook_inbox.sql` creates the durable inbox table but has not been applied.
- No asynchronous processor, retry/dead-letter worker or periodic authoritative reconciliation is implemented/deployed.

### Minimal native Go HTTP service — `internal/httpapi`
- `aegis serve` mounts `/webhooks/github`, `/livez` and `/readyz`.
- Uses bounded HTTP timeouts and graceful shutdown.
- Defaults to `127.0.0.1:8080`.
- Requires database and webhook-secret configuration; secret values must be injected through a secret manager/environment.
- It does not yet expose authenticated tenant, OIDC, GitHub user linking, consent or grant APIs.
- It is not deployed and must not be exposed publicly without trusted HTTPS ingress and network policy.

## 8. CI, tests and validation performed

### Repository CI
The checked-in GitHub Actions workflow:
- Runs on pushes to `main`, `feat/**`, `fix/**`, pull requests and manual dispatch.
- Grants only `contents: read`.
- Pins checkout and setup-go actions to immutable commit SHAs.
- Disables checkout credential persistence.
- Checks gofmt, runs `go vet`, race-enabled tests and builds the CLI.

The workflow's existence is verified in the repository. A fresh GitHub-hosted CI run is not claimed unless a corresponding Actions run is observed.

### Local validation evidence from 2026-12-19
The following commands completed successfully in the Lightning development workspace:
- `gofmt` cleanliness check.
- `go test -count=1 ./...`
- `go vet ./...`
- `CGO_ENABLED=1 CC=/usr/bin/gcc go test -race -count=1 ./...`
- `go test -shuffle=on -count=5 ./...`
- `go build -o /tmp/aegis-final-local-gate ./cmd/aegis`
- `go mod verify`
- `go mod tidy -diff`
- `git diff --check`
- Targeted tests after the webhook body-limit adjustment: `go test -count=1 ./internal/githubwebhook ./internal/httpapi ./cmd/aegis`.

The broad suite was run before the final webhook byte-limit constant adjustment and documentation edits; targeted affected-package tests were run after that code adjustment. Formatting and diff checks were repeated after documentation edits.

### PostgreSQL integration limitation
The targeted Postgres integration command was invoked:
`go test -v -count=1 -run Postgres ./internal/migrate ./internal/githubwebhook ./internal/controlplane ./internal/capability ./internal/lease`

The integration suites skipped because `AEGIS_TEST_DATABASE_URL` was absent. Therefore, no live Go-runtime proof is claimed for migrations, webhook persistence, SQL authorization, nonce contention or lease fencing against Neon. Prior schema/catalog inspection is not a substitute for these tests.

### Secret scan
A targeted source/docs/migration/config scan at the time reported no suspicious secret-bearing files. This does not replace a dedicated secret scanner or prove absence of all credential exposure. No private key, database URL or token value is included in this document.

## 9. Execution isolation assessment

The Lightning host was probed without executing customer code:
- `/dev/kvm` was absent.
- Bubblewrap was available; a harmless user/PID/network namespace probe running `/usr/bin/true` succeeded.
- Docker daemon reported availability, cgroup v2 and built-in seccomp; no local images were present.
- The current Studio process could not write to the cgroup hierarchy.
- Direct `unshare -Ur`/mount namespace probes were unavailable.
- No pinned worker image, seccomp profile, resource-policy test suite, adversarial sandbox review or independent production worker boundary exists.

These probes do not establish a safe multi-tenant hostile-code sandbox. No customer repository code was executed. Customer-code execution remains prohibited until a separately hosted, reviewed isolation boundary is built and tested.

## 10. Current production gate summary

| Area | State | Evidence / remaining work |
|---|---|---|
| GitHub App access to Citiviser | PASS | Live installation and exact read-only repository token check. |
| Citiviser immutable snapshot | PASS | Commit, tree/blob verification and manifest digest recorded above. |
| Local Go validation | PASS | Local test, vet, race, shuffle, build and module-integrity runs passed as recorded. |
| CI workflow definition | PASS | Workflow is checked in; fresh hosted run not independently observed. |
| Neon migrations 0002–0004 | PASS | Catalog/ledger checksum verification. |
| Migration runner against Neon | PARTIAL | Code/unit tests exist; no live Go runtime execution yet. |
| Migration 0005 webhook inbox | BLOCKED | Not applied; table absent. |
| PostgreSQL integration suites | BLOCKED | Test DSN missing; suites skipped. |
| OIDC identity provider | BLOCKED | Provider not selected/configured. |
| GitHub user identity/authority | BLOCKED | OAuth callback, state/PKCE and installer authority checks not implemented. |
| Owner consent and tenant activation | PARTIAL | Schema and fail-closed authorizer exist; no authenticated provisioning transaction. Citiviser remains pending. |
| Webhook intake | PARTIAL | Signed/bounded/idempotent local handler exists; not deployed, schema absent, no worker/reconciliation. |
| HTTP control plane | PARTIAL | Webhook and health endpoints only; no authenticated tenant API; not deployed. |
| Customer-code isolation | BLOCKED | No reviewed microVM/equivalent production worker boundary or adversarial proof. |
| GitHub writes/PR/merge/deploy | BLOCKED BY DESIGN | App remains read-only; no write capability path enabled. |
| Durable audit publication | PARTIAL | Hash-chain primitives/schema; external checkpoint publication and durable writer absent. |
| Observability/incident response | BLOCKED | No production telemetry, alerts, on-call or tested response routing. |
| Backup/restore/DR | BLOCKED | No approved RPO/RTO, automated backups or restore drill. |
| Supply-chain security | PARTIAL | Go module integrity checked; dedicated vulnerability scan/SBOM/image scan/penetration review outstanding. |
| Deployment/rollback | BLOCKED | No production ingress, deployment, rollback or post-deploy health evidence. |
| Independent security/release sign-off | BLOCKED | No independent review or release approval recorded. |

## 11. Remaining work in dependency order

1. Privately configure a direct, non-pooler Neon development connection in Lightning Studio as `AEGIS_DATABASE_URL` and `AEGIS_TEST_DATABASE_URL`. Do not paste the DSN into chat or commit it. Set `AEGIS_TEST_DATABASE_ALLOW_MIGRATIONS=1` only for intentional additive migration testing against the isolated development database.
2. Run `aegis migrate status`; review pending versions and checksums. Then run `aegis migrate up` against the isolated development branch and independently verify migration 0005 and the ledger.
3. Run all PostgreSQL integration suites. Preserve output and verify distinct backend sessions for contention tests.
4. Select an OIDC provider and configure issuer, client registration, callback URI and secret storage. Implement state/nonce/PKCE, callback validation, secure sessions, CSRF, logout and immutable `(issuer, subject)` identity mapping.
5. Implement GitHub user authorization/linking and verify installer identity, installation ownership, user authority and exact repository access.
6. Implement explicit owner consent and transactional principal/membership/grant/consent provisioning. Keep Citiviser pending until this succeeds and is independently re-read.
7. Deploy webhook intake behind HTTPS ingress, apply migration 0005, implement durable processing/retry/dead-letter and periodic authoritative GitHub reconciliation. Removal/suspension must fail closed; added repositories must not be auto-authorized.
8. Build a separately hosted execution worker with pinned immutable images, OS-level isolation, seccomp, cgroup limits, no network by default, immutable workspaces and adversarial isolation tests. Do not use the shared Studio for customer code.
9. Implement durable audit writing and external checkpoints, telemetry/alerts, incident runbooks, backup/restore and disaster-recovery drills.
10. Add vulnerability/dependency/image scanning, SBOM/provenance, load/soak/fault-injection tests, penetration review, deployment canary/rollback and independent security sign-off.
11. Only after all blocking gates close: deploy, run post-deployment synthetic checks, verify tenant isolation/revocation and record explicit human release approval.

## 12. Workspace preservation and Git delivery record

At the start of this documentation/commit task:
- HEAD and `origin/feat/secure-core-foundation` both pointed to `651e13844c34308c05c0aa01677802fbafbfcc11`.
- The tracked source/docs listed in the working tree had local modifications and new untracked source/docs/migrations.
- A pre-existing untracked executable named `aegis` was present: 10 MB, ELF 64-bit x86-64, SHA-256 `c25d89ca085eff31df84fdb8dcfd7d014b59cf74794137f5f41508128d6f88ef`.
- That executable is intentionally preserved in place and excluded from source control because it is a generated host-specific binary. It is not deleted, renamed or overwritten by this documentation work.
- No force-push, branch deletion, merge or deployment is authorized by this record.
- The Git push result, final commit hash, post-push remote comparison and final clean/retained workspace status must be appended below after execution; do not infer success from a local commit.

### Final Git delivery (verified 2026-12-19)
- Engineering commit: `3b5805a14ca9c9bf812ccc6658599dce74414dbb`.
- Commit subject: `feat: add postgres control plane and secure webhook foundation`.
- Documentation receipt commit: recorded in the subsequent commit that adds this verified delivery receipt.
- Pushed branch: `feat/secure-core-foundation`.
- Push confirmation: GitHub accepted `651e138..3b5805a` for `origin/feat/secure-core-foundation`.
- Remote branch HEAD was independently queried with `git ls-remote` and matched local HEAD `3b5805a14ca9c9bf812ccc6658599dce74414dbb` before this receipt update.
- Tracked working tree after the engineering commit: clean; local branch matched its upstream.
- Preserved local binary: `aegis`, 10 MB ELF x86-64; SHA-256 `c25d89ca085eff31df84fdb8dcfd7d014b59cf74794137f5f41508128d6f88ef`. It remains untracked and unchanged.
- Validation: gofmt, `go test -count=1 ./...`, `go vet ./...`, `CGO_ENABLED=1 CC=/usr/bin/gcc go test -race -count=1 ./...`, `go test -shuffle=on -count=5 ./...`, `go build -o /tmp/aegis-prepush-20261219 ./cmd/aegis`, `go mod verify`, `go mod tidy -diff`, `git diff --check`, staged secret-pattern scan — all passed.
- PostgreSQL integration suites were not executed against Neon: `AEGIS_TEST_DATABASE_URL` was absent and the opt-in tests skipped. Migration 0005 remains unapplied.
- Remaining untracked artifact: only the intentionally preserved `aegis` executable. No other source or documentation changes were left unstaged.

---

## 13. Source-of-truth documents

- `README.md` — project purpose, layout, safe operating envelope and commands.
- `docs/ARCHITECTURE.md` — trust zones and separation invariants.
- `docs/THREAT_MODEL.md` — assets, adversaries and priority threats.
- `docs/VALIDATION_PLAN.md` — test strategy and acceptance criteria.
- `docs/GITHUB_APP_AUTH.md` — GitHub App credential and token-scope contract.
- `docs/GITHUB_SNAPSHOT.md` — immutable snapshot verification model.
- `docs/ENTERPRISE_ONBOARDING.md` — owner identity, GitHub linking, consent and webhook reconciliation design.
- `docs/EXECUTION_AND_OPERATIONS_SECURITY.md` — execution isolation, incident, audit, deployment and recovery gates.
- `docs/FIRST_CUSTOMER_PILOT.md` — Citiviser's verified and pending onboarding state.
- `docs/PRODUCTION_GATE_MATRIX.md` — release-blocking status and dependency sequence.
- `docs/BUILD_STATUS.md` — implementation and validation record.
- `docs/ROADMAP.md` — milestone plan.

**Interpretation rule:** a design, schema, local unit test, successful repository read or checked-in CI workflow is not proof of a deployed end-to-end production control. The production gate matrix remains authoritative for release status.
