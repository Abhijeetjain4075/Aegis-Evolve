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
- [ ] Register/install the App and configure runtime secrets in Lightning Studio; no real App credentials have been supplied or exercised.
- [ ] Verify tenant-to-repository authorization, explicit consent and ownership beyond the App's installation-level identity check.
- [ ] Persist source snapshot and provenance metadata in a durable, tenant-scoped store.
- [ ] License/provenance inventory and policy for upstream-preserving changes.

## M2 — Policy and evidence service

- Versioned policy compiler, signed policies and external approvals.
- Durable distributed one-time capability consumption.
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
