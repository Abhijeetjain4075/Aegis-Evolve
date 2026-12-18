# Build status — Aegis-Evolve security kernel, GitHub snapshot and App token provider

**Snapshot date:** 2026-12-19
**Stage:** M0 foundation and M1 read-only repository acquisition slice implemented locally; real GitHub App credentials still pending
**Version:** 0.2.0-dev

## Implemented

- Conservative cross-platform repository path validation and path-set collision detection.
- Deterministic snapshot manifests with file-content SHA-256 digests, strict Git mode allow-list, size limits, and Git LFS pointer rejection.
- Verification of manifest metadata and recomputation against actual supplied snapshot bytes.
- Patch change classification with file-count/byte limits, Git object-mode checks, protected-path denial, and independent-approval classifications.
- Short-lived Ed25519 capability tokens with canonical payload checks, signer/audience/tenant/repository/base-commit/policy bindings, path and operation scopes, bounded batch checks, and a process-local replay-guard reference.
- Hash-chained audit records with sequence, metadata, monotonic timestamp checks, and verification against an externally stored checkpoint.
- Read-only GitHub REST snapshot library: pins one default-branch commit, fetches its recursive tree and blobs by immutable object IDs, reconstructs and verifies root/subtree Git tree SHAs, verifies blob content against Git blob IDs, and creates a SHA-256 manifest.
- GitHub App token provider: RS256 JWT generation with numeric App ID or Client ID issuer, RSA PKCS#1/PKCS#8 key validation, installation/account identity check, one-repository Contents: read + Metadata: read token request, response-scope and expiry validation, redirect refusal, bounded token cache, per-repository singleflight, and compatibility with the newer variable-length stateless installation-token format.
- Runtime secret constructor reads AEGIS_GITHUB_APP_ISSUER, AEGIS_GITHUB_INSTALLATION_ID and AEGIS_GITHUB_APP_PRIVATE_KEY_PEM without logging their values. No real App credentials are configured in this workspace.
- End-to-end mock integration test connects the GitHub App token provider directly to the snapshot client; it verifies the JWT signature, least-privilege token scope and retrieved file content.
- CLI commands: version, validate-path, and read-only snapshot OWNER REPOSITORY. Snapshot command verifies repository identity and manifest, then prints metadata and digest only; source contents are not printed or written to disk.
- Owner review routing, architecture/threat/validation docs, snapshot trust-model guide and App-credential guide.
- A least-privilege, SHA-pinned CI workflow draft exists in the Lightning workspace but is not in the GitHub branch because the connected GitHub App lacks workflow-file push permission.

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
- The snapshot and App-token components have been tested against local mock HTTP servers and local Git object fixtures. They have not yet been exercised against a live private/customer repository or a real GitHub App installation.
- The GitHub App provider is implemented but no real App registration, issuer, installation ID or private key has been configured. Installation/permission checks are mock-tested; tenant consent, ownership proof and full tenant-to-repository authorization remain unimplemented.
- No control-plane API, durable tenant database, KMS/HSM-backed private-key service/rotation, distributed replay store, isolated untrusted-code execution, independent signed evidence attestation, telemetry ingestion, deployment controller or recovery system is implemented.
- The path-based secret deny-list is not a source-content secret scanner.
- The audit hash chain requires an independently stored trusted checkpoint; this package does not provide immutable external storage.
- No customer repository code has been executed by the verification engine.
- No production merge, release, deployment or customer-data processing is enabled.
- Kaggle GPU resources were not used; this deterministic Go foundation does not require model training.

This is a development evidence record, not a security certification or production-readiness declaration.
