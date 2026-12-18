# Build status — Aegis-Evolve security kernel, GitHub snapshot and App token provider

**Snapshot date:** 2026-12-18
**Stage:** M0 complete locally; M1 snapshot and App-token libraries implemented; real credentials/configuration pending
**Version:** `0.1.0-dev`

## Implemented

- Conservative cross-platform repository path validation and path-set collision detection.
- Deterministic snapshot manifests with file-content SHA-256 digests, strict Git mode allow-list, size limits, and Git LFS pointer rejection.
- Verification of manifest metadata and recomputation against actual supplied snapshot bytes.
- Patch change classification with file-count/byte limits, Git object-mode checks, protected-path denial, and independent-approval classifications.
- Short-lived Ed25519 capability tokens with canonical payload checks, signer/audience/tenant/repository/base-commit/policy bindings, path and operation scopes, bounded batch checks, and a process-local replay-guard reference.
- Hash-chained audit records with sequence, metadata, monotonic timestamp checks, and verification against an externally stored checkpoint.
- Read-only GitHub REST snapshot library: pins one default-branch commit, fetches its recursive tree and blobs by immutable object IDs, reconstructs and verifies the root/subtree Git tree SHAs, verifies blob content against Git blob IDs, and creates a SHA-256 manifest.
- GitHub App token provider: RS256 JWT generation with App ID or Client ID issuer, strict RSA PEM validation, installation/account identity check, one-repository Contents: read + Metadata: read token request, response-scope and expiry validation, no redirects, bounded token cache and per-repository singleflight.
- Runtime secret constructor consumes AEGIS_GITHUB_APP_ISSUER, AEGIS_GITHUB_INSTALLATION_ID and AEGIS_GITHUB_APP_PRIVATE_KEY_PEM without logging values. No real App credentials are configured in this workspace.
- End-to-end local mock test connects the GitHub App token provider directly to the snapshot client; it verifies the JWT signature, least-privilege token scope and retrieved file content.
- Snapshot adapter rejects truncated trees, untrusted API origins, redirects, malformed tokens, unsafe/case-colliding paths, symlinks, submodules, unsupported Git modes, and snapshots above conservative resource ceilings.
- Mock-server integration tests cover branch and repository identity mismatch, redirect attempts, token validation, response limits, tree/blob substitution, hostile tree structures, and GitHub URL path escaping. A test invokes a local bare Git repository's `git mktree` command as an independent tree-serialization oracle.
- Minimal CLI, CLI tests, owner review routing, architecture/threat/validation docs and roadmap.
- A least-privilege CI workflow draft with SHA-pinned GitHub Actions exists locally but is not included in the published branch: the connected GitHub App rejected workflow-file pushes because it lacks the required workflows permission.

## Local validation

All checks were executed in the connected Lightning Studio Linux/amd64 CPU container with Go 1.27.4. Both GitHub clients currently send API version 2026-03-10.

- Formatting, `git diff --check`, static analysis and unit tests.
- Test coverage by package.
- Shuffled/repeated tests (20 iterations).
- Race detector with CGO enabled and GCC.
- Bounded fuzzing of repository paths, capability-token parsing, and GitHub branch-ref validation.
- Cross-compilation for Linux ARM64, Windows AMD64/ARM64 and macOS ARM64.
- GitHub App mock tests for JWT signature/claims, PKCS#1/PKCS#8 RSA keys, issuer formats, installation/account identity, requested repository and permission scope, token expiry/refresh, bounded cache, concurrent singleflight, redirect refusal, environment-secret loading and the end-to-end App-token-to-snapshot path.
- CLI smoke tests.
- YAML parsing of the local CI workflow draft.
- Focused source scan for common credential patterns; no matches in source candidates.
- No Kaggle GPU workload was launched; the Go snapshot/security-kernel milestone is CPU work and does not require model training.

### Final measured results for this source revision

| Package | Statement coverage |
|---|---:|
| cmd/aegis | 95.7% |
| internal/capability | 81.0% |
| internal/githubapp | 87.8% |
| internal/githubsource | 84.3% |
| internal/ledger | 76.7% |
| internal/manifest | 81.4% |
| internal/policy | 87.1% |
| internal/repopath | 90.7% |

- `go test -json ./...` recorded 113 passing test/subtest events and 0 failing events across 8 packages.
- Three-second bounded fuzz sessions executed 11,441 path-validator cases, 50,939 capability-token parser cases, and 16,919 branch-ref validation cases. These are fuzz executions, not independent production trials or a security proof.
- `go test -shuffle=on -count=20 ./...` passed for every package.
- `CGO_ENABLED=1 CC=gcc go test -race ./...` passed for every package.
- Cross-compilation passed for linux/arm64, windows/amd64, windows/arm64 and darwin/arm64.
- CLI smoke test returned `0.1.0-dev` and accepted a safe repository-relative path.
- Workflow YAML parsing and focused credential-pattern scan passed. The workflow remains local because workflow-file push permission is missing.
Coverage is statement coverage of package tests; it is not semantic completeness, exploit coverage or production assurance.

## Important limits

- These are local development test results, not a GitHub-hosted CI run or independent security assessment.
- The snapshot adapter has been exercised with local mock HTTP servers and the local Git `mktree` oracle. It has not yet been run against a real private/customer repository.
- The App-token provider is implemented and wired by interface to the snapshot library, but no real App registration, key or installation has been configured/tested. Installation/permission checks are mock-tested; tenant consent, proof of ownership, and a full tenant-to-repository authorization service remain unimplemented.
- No control-plane API, durable database, KMS/HSM-backed private-key service/rotation, distributed replay store, isolated worker runtime, evidence attestation service, telemetry ingestion, deployment controller or recovery system is implemented.
- The path-based secret deny-list is not a source-content secret scanner.
- The audit hash chain requires an independently stored trusted checkpoint; this package does not provide immutable storage.
- No customer repository code has been executed.
- No production merge, release, deployment or customer-data processing is enabled.

This is a development evidence record, not a security certification or production-readiness declaration.
