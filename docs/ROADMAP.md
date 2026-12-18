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

- GitHub App installation and repository ID verification.
- Explicit tenant consent and ownership proof.
- Snapshot acquisition from fixed commit and immutable Git tree.
- Complete Git object-mode, submodule, LFS and symlink policy.
- Provenance and license inventory.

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
