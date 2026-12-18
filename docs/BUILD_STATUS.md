# Build status — initial security-kernel foundation

**Snapshot date:** 2026-12-18
**Stage:** M0 foundation / development only
**Version:** `0.1.0-dev`

## Implemented

- Conservative cross-platform repository path validation and path-set collision detection.
- Deterministic snapshot manifests with file-content SHA-256 digests, strict Git mode allow-list, size limits, and Git LFS pointer rejection.
- Verification of manifest metadata and recomputation against the actual supplied snapshot bytes.
- Patch change classification with file-count/byte limits, Git object-mode checks, protected-path denial, and independent-approval classifications.
- Short-lived Ed25519 capability tokens with canonical payload checks, signer/audience/tenant/repository/base-commit/policy bindings, path and operation scopes, bounded batch checks, and a process-local replay-guard reference.
- Hash-chained audit records with sequence, metadata, monotonic timestamp checks, and verification against an externally stored checkpoint.
- Minimal CLI and owner review routing. A least-privilege CI workflow draft with pinned GitHub Action commit SHAs was prepared locally but is not in the published branch because the connected GitHub App lacks the required workflows permission.

## Local validation evidence

Executed in the connected Lightning Studio Linux/amd64 CPU container with Go 1.27.4:

| Check | Result |
|---|---|
| `gofmt` formatting | Pass |
| `git diff --check` | Pass |
| `go vet ./...` | Pass |
| `go test -cover ./...` | Pass |
| `go test -shuffle=on -count=20 ./...` | Pass |
| `CGO_ENABLED=1 CC=gcc go test -race ./...` | Pass |
| Path validator fuzz target (3–5 second sessions) | Pass |
| Capability token parser fuzz target (3–5 second sessions) | Pass |
| Linux ARM64 build | Pass |
| Windows AMD64 build | Pass |
| Windows ARM64 build | Pass |
| macOS ARM64 build | Pass |
| CLI smoke tests | Pass |
| Local CI workflow draft YAML parse | Pass |
| Focused source-pattern scan for common credential formats | No matches |

Coverage observed before the final CLI test additions: capability 81.0%, ledger 76.7%, manifest 81.4%, policy 87.1%, and repository-path validation 90.7%. Re-run coverage after the final source revision before treating these percentages as the final baseline.

## Important limits

- A local validation run is not a GitHub-hosted CI result. GitHub-hosted CI cannot run until the local workflow draft is published after the connected app is granted workflow permission.
- No independent security review or penetration test has occurred.
- No GitHub App, verified installation/tenant authorization, ownership proof, control-plane API, durable database, KMS/HSM signing-key service, distributed replay store, isolated worker runtime, evidence attestation service, telemetry ingestion, deployment controller or recovery system is implemented.
- The path-based secret deny-list is not a source-content secret scanner.
- The audit hash chain requires an independently stored trusted checkpoint; the current package does not provide immutable storage.
- No customer repository code has been executed.
- The Lightning container did not expose a local GPU; Kaggle GPU resources were not invoked because no ML/training workload belongs in this deterministic Go foundation milestone.
- No production merge, release, deployment or customer-data processing is enabled.

This document records local development evidence only; it is not a security certification or production-readiness declaration.
