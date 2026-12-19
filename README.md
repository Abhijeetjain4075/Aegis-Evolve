# Aegis-Evolve

Aegis-Evolve is an evidence-driven software change platform. It is being built to inspect repositories, form bounded improvement proposals, verify changes in isolated environments, and deliver reviewable GitHub pull requests with an auditable evidence trail.

**The agent may propose; independent controls decide what may execute and what may ship.**

## Status

This repository contains the first security-kernel foundation, not a production-ready autonomous engineering service. Implemented foundations: conservative repository-path validation, deterministic snapshot manifests, patch-risk classification, short-lived Ed25519 capability claims with explicit issuer/tenant/repository/base-commit/policy binding, hash-chained audit records, a read-only GitHub snapshot library that verifies Git tree and blob object IDs, and a GitHub App installation-token provider that is locally tested but not yet configured with real App credentials.

Not implemented: a live GitHub App registration/credential configuration and tenant authorization service, tenant consent and ownership proof, control-plane API, worker isolation, persistent replay protection, durable evidence storage, telemetry, deployment orchestration, or multi-tenant operations.

Do not use this prototype to execute untrusted repository code, process customer secrets, merge pull requests automatically, or deploy to production.

## Layout

- `cmd/aegis`: local diagnostic CLI.
- `internal/repopath`: path validation and collision checks.
- `internal/manifest`: content-derived snapshot manifests.
- `internal/policy`: patch-risk classification and change limits.
- `internal/capability`: Ed25519 scoped capabilities and a process-local replay-guard reference.
- `internal/ledger`: hash-chained audit records and trusted-checkpoint verification.
- `internal/githubsource`: read-only GitHub default-branch snapshot acquisition with commit pinning and Git object-hash verification.
- `internal/githubapp`: GitHub App RS256 JWT and one-repository read-only installation-token provider; runtime credentials are not yet configured.
- `docs/`: architecture, threat model, validation plan and roadmap.

See [docs/BUILD_STATUS.md](docs/BUILD_STATUS.md) for the implementation boundary and validation record, [docs/GITHUB_SNAPSHOT.md](docs/GITHUB_SNAPSHOT.md) for the snapshot trust model, and [docs/GITHUB_APP_AUTH.md](docs/GITHUB_APP_AUTH.md) for the App credential contract.

## Read-only snapshot command

After configuring the GitHub App runtime secrets listed in [docs/GITHUB_APP_AUTH.md](docs/GITHUB_APP_AUTH.md), run:

```sh
go run ./cmd/aegis snapshot OWNER REPOSITORY
```

The command reads the default branch through the read-only GitHub App token provider, verifies the Git tree/blob IDs and manifest, then prints repository identity, pinned commit, file count and manifest digest. It does not print source contents or write to GitHub.

## Local checks

Requires Go 1.27 or newer.

```sh
gofmt -w .
go vet ./...
go test ./...
go test -race ./...
go build ./cmd/aegis
```

Examples:

```sh
go run ./cmd/aegis version
go run ./cmd/aegis validate-path src/main.go
go run ./cmd/aegis snapshot OWNER REPOSITORY
```

## Engineering rules

1. Separate identity, authorization, policy, execution, verification and delivery.
2. Never give proposal workers production credentials or broad GitHub write permissions.
3. Treat repository files, issue text, telemetry, package scripts and model output as untrusted input.
4. Bind every proposed patch to an immutable base commit and content-addressed snapshot.
5. The proposing agent cannot approve its own work.
6. Security-sensitive changes require independent approval.
7. Measure accepted outcomes, reviewer edits, regressions, escaped defects and total cost—not generated lines.

## Licensing

No license file has been selected. Do not assume permission to reuse or redistribute this repository's contents.
