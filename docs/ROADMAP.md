# Roadmap and exit gates

## M0 — Security-kernel foundation

- [x] Go module and minimal CLI.
- [x] Conservative path validation and collision checks.
- [x] Deterministic content-derived snapshot manifest.
- [x] Patch-risk classification and bounded change size.
- [x] Short-lived Ed25519 capability claim format.
- [x] Hash-chained audit format with trusted-checkpoint verification.
- [x] Review, fuzz, race-test and cross-platform validate in the local Lightning CPU workspace.
- [ ] Publish the locally prepared, SHA-pinned CI workflow after granting the GitHub connection workflows permission.
- [ ] Independent code review and release policy.
- [ ] Observe a successful GitHub-hosted CI run on the review branch.

## M1 — Repository identity and immutable acquisition

- [x] Read-only GitHub REST snapshot library: resolves the default branch to one commit, then reads immutable commit/tree/blob object IDs.
- [x] Reconstruct and verify recursive Git tree objects against the root tree SHA; independently checked against Git `mktree`.
- [x] Verify downloaded Git blob bytes against their Git object IDs, then build a SHA-256 content manifest.
- [x] Reject truncated trees, unsupported object modes, symlinks, submodules, LFS pointers, unsafe paths, path collisions and snapshots above bounded resource ceilings.
- [x] GitHub App JWT and installation-token provider library: RS256, App ID/Client ID issuer, installation/account check, one-repository token request, Contents: read + Metadata: read only.
- [x] Validate token expiry/permissions/repository scope, prevent redirects, bound cache and coalesce concurrent token minting.
- [x] End-to-end mock integration from App token minting through immutable GitHub snapshot verification.
- [x] Read-only snapshot CLI that uses runtime secrets, verifies the returned repository/manifest identity and emits metadata/digest only.
- [x] Register/install the App, configure runtime secrets and verify a live read-only snapshot against the installed Aegis-Evolve repository. Private/customer repository and tenant authorization tests remain open.
- [x] Add tenant/principal/membership/repository-grant/consent/audit schema to the isolated Neon development branch.
- [x] Add fail-closed SQL repository authorizer binding authenticated issuer/subject, active membership, exact repository ID/owner/name/installation and consent evidence.
- [ ] Implement a trusted identity provider and authenticated owner onboarding/consent provisioning flow.
- [x] Add the Citiviser repository to the restricted Aegis GitHub App installation with only Contents: read and Metadata: read; verify exact repository-scoped token and full immutable snapshot. Snapshot verified for commit `9ed410296f697d8681e8d9ed9501485a65ba5534` (510 files; manifest `352c55673bd30b836d1878bc5ba54353db9977e39d9d0235b2c4fd94432b4efd`).
- [ ] Activate the Citiviser tenant only after identity, installation and consent checks are durably committed.
- [ ] Persist source snapshot and provenance metadata in a durable, tenant-scoped store.
- [ ] License/provenance inventory and policy for upstream-preserving changes.

## M2 — Policy and evidence service

- Versioned policy compiler, signed policies and external approvals.
- [x] PostgreSQL atomic-UPSERT one-time nonce adapter and schema migration; applied and catalog-verified on isolated Neon development database.
- [x] PostgreSQL job lease adapter with atomic claims, database-clock expiry and monotonic fencing tokens; schema applied and catalog-verified on isolated Neon development database.
- [x] Add pgx-backed, 16-connection replay/job-lease integration tests with independent backend PID assertions.
- [ ] Run replay, lease and control-plane authorization integration tests against Neon using a direct (non-pooler) AEGIS_TEST_DATABASE_URL; test harness currently skips without the secret.
- Append-only audit store, signed checkpoints and retention controls.
- Evidence schema binding tests, artifacts, runner image, policy and source digests.

## M3 — Disposable verification fabric

- Per-job microVM or equivalent hardened isolation.
- No host secrets or Docker socket; restricted filesystem/network.
- CPU, memory, process, storage, wall-clock and egress limits.
- Independent verifier and reproducible evidence.

## M4 — Review-only delivery

- Narrow GitHub App installation tokens.
- Branch and pull-request creation only.
- Required checks, CODEOWNERS and protected branches.
- No automatic merge or deploy before a separate release-control programme passes.

## M5 — Controlled production pilots

- One repository, one tenant, bounded low-risk tasks.
- Shadow mode, human approval and canary.
- Rollback/restore drills, incident response, cost controls and security review.
- Publish accepted patch rate, reviewer edits, regressions, escaped defects, MTTR, verified savings and cost per accepted change.

## Launch rule

A roadmap checkbox is not evidence. Every gate needs an artifact, reproducible test, owner and independent sign-off. M0 completion does not authorize production use.


## Next enterprise onboarding milestone

- [ ] Implement the product-initiated GitHub App installation/OAuth callback flow, one-time state, installer/installation verification, numeric GitHub identity linking, repository authority check, exact repository selection and explicit owner consent.
- [ ] Implement signed, idempotent GitHub webhook ingestion and reconciliation for installation/repository changes; suspend grants immediately on access loss.
- [ ] Select and configure the production OIDC identity provider before enabling tenant principals.
- [ ] Implement the native Go HTTP control-plane routes and transactionally provision tenant membership, repository grant and consent event.
- [ ] Run real Neon multi-session integration tests and cross-tenant authorization/revocation tests before enabling tenant activation.

See [ENTERPRISE_ONBOARDING.md](ENTERPRISE_ONBOARDING.md) for the design and release-blocking acceptance tests.

- [x] Implement native checksum-verified migration runner with advisory locking, transactional migration+ledger writes, drift detection and CLI status/up commands.
- [ ] Execute migration runner against the isolated Neon development branch and verify the pre-existing 0002–0004 checksums remain unchanged; configure a direct (non-pooler) AEGIS_TEST_DATABASE_URL for live Go integration tests.

- [x] Implement bounded, signed, idempotent GitHub installation/repository webhook intake and normalized durable inbox schema.
- [ ] Mount webhook intake in the authenticated Go HTTP service, provision its secret through a secret manager, apply migration 0005 with the Go runner, and implement reconciliation/suspension worker plus periodic authoritative GitHub reconciliation.

- [x] Add a minimal native Go HTTP service with `/webhooks/github`, `/livez`, `/readyz`, bounded transport settings and graceful shutdown.
- [ ] Implement the authenticated OIDC control-plane endpoints, consent/grant transaction, signed webhook worker/reconciliation and production ingress/network policy before exposing the service publicly.


The release source of truth is [PRODUCTION_GATE_MATRIX.md](PRODUCTION_GATE_MATRIX.md). Production remains blocked until every required gate is independently evidenced; do not infer readiness from the local test suite.
