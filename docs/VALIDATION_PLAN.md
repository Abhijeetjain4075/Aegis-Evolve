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
- Audit-chain integrity, ordering and anchored-tail checks.

## Additional GitHub snapshot validation

- Recursive Git tree hash reconstruction against the commit's immutable tree SHA.
- Nested directory SHA mismatch, root tree mutation, missing parent directory, empty directory, .git path, case-insensitive collision and unexpected directory-size rejection.
- Independent Git CLI oracle: create a local bare repository and use git mktree to compare adapter tree reconstruction with Git's object serialization.
- Git blob SHA-1/SHA-256 verification, content substitution, response-size bounds, redirect refusal, invalid token syntax and trusted API origin checks.
- Snapshot tests use local mock HTTP servers and a local temporary Git object database; they do not require customer credentials or execute repository content.

## Required adversarial suites

| Suite | Cases | Acceptance |
|---|---|---|
| Paths/snapshots | traversal, absolute paths, backslashes, DOS devices, case aliases, symlink, submodule, LFS, oversized files | Unsafe or ambiguous input rejected |
| Capabilities | bit flips, malformed token, wrong audience, tenant/repo/base, expiry, future time, long TTL, scope violation, replay | No invalid or out-of-scope capability accepted |
| Patch policy | secrets, workflows, policy dir, dependency manifests, auth/security, migrations, infra, deletion, aggregate limits | Protected denied; sensitive require approval |
| Ledger | mutation, sequence gap, reorder, broken link, invalid digest, checkpoint truncation | Corruption and anchored truncation detected |
| Isolation (not implemented) | filesystem/syscall escape, process tree, DNS rebinding, metadata IP, egress, CPU/memory/disk exhaustion | Worker cannot reach host, secrets or other tenants |
| Evidence (not implemented) | forged result, artifact substitution, stale attestation, policy downgrade | Delivery rejects mismatched evidence |
| Recovery (not implemented) | partial migration, canary regression, retries, restore | RTO/RPO and data invariants met |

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
```

Fuzzing commands are bounded experiments, not a substitute for a dedicated CI fuzzing budget or independent security review.
