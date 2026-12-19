# Aegis-Evolve

Aegis-Evolve is an evidence-driven software change platform. It is being built to inspect repositories, form bounded improvement proposals, verify changes in isolated environments, and deliver reviewable GitHub pull requests with an auditable evidence trail.

**The agent may propose; independent controls decide what may execute and what may ship.**

## Status

This repository contains the first security-kernel foundation, not a production-ready autonomous engineering service. Implemented foundations: conservative repository-path validation, deterministic snapshot manifests, patch-risk classification, short-lived Ed25519 capability claims with explicit issuer/tenant/repository/base-commit/policy binding, a PostgreSQL atomic-UPSERT replay guard, PostgreSQL fenced job leases, a pgx database/sql driver, and hash-chained audit records, a read-only GitHub snapshot library that verifies Git tree and blob object IDs, and a GitHub App installation-token provider live-verified against Aegis-Evolve and Citiviser with exact one-repository read-only scope.

Partially implemented: tenant, principal, membership, repository-grant, consent-event and audit schemas are applied to the isolated Neon development database; a server-side SQL authorizer enforces active tenant, principal membership, exact repository/installation binding and read-only consent. The first customer tenant, Citiviser, is registered as pending with no principal, membership, repository grant or consent. The Aegis GitHub App now passes the live repository-installation check, validates a token scoped to exactly Citiviser with Contents and Metadata read-only, and has completed a full read-only snapshot with Git tree/blob integrity checks. The verified snapshot is commit 9ed410296f697d8681e8d9ed9501485a65ba5534, 510 files, 9,550,771 bytes, manifest SHA-256 352c55673bd30b836d1878bc5ba54353db9977e39d9d0235b2c4fd94432b4efd. Tenant identity, owner consent and authorization remain pending. Not yet implemented: trusted identity provider, authenticated owner/consent provisioning workflow, full tenant HTTP control-plane API, webhook reconciliation worker, microVM isolation, durable audit writer/checkpoint publication, evidence attestation, telemetry/alert routing, deployment orchestration, backup/restore automation, or production multi-tenant operations. A native Go migration runner, signed GitHub webhook intake, and minimal HTTP service (`aegis serve`) are implemented locally; migration 0005 is not applied and the service is not deployed. The replay/lease and tenant schemas are applied to the separate Neon Aegis development project; live multi-connection Go integration tests still require AEGIS_TEST_DATABASE_URL. A checksum-verified, advisory-lock-serialized migration runner is now embedded in the CLI (`aegis migrate status|up`); it has local unit coverage but has not yet been exercised against Neon from the Go runtime.

Do not use this prototype to execute untrusted repository code, process customer secrets, merge pull requests automatically, or deploy to production.

## Layout

- `cmd/aegis`: local diagnostic CLI.
- `internal/repopath`: path validation and collision checks.
- `internal/manifest`: content-derived snapshot manifests.
- `internal/policy`: patch-risk classification and change limits.
- `internal/capability`: Ed25519 scoped capabilities, a process-local test/reference guard, and a PostgreSQL-backed atomic replay guard.
- `internal/lease`: PostgreSQL job leases with monotonic fencing tokens; stale owners cannot renew or release a newer lease.
- `internal/controlplane`: fail-closed SQL authorization requiring a verified principal, active tenant membership, exact repository/installation grant and matching read-only consent evidence.
- `internal/migrate` and `migrations`: embedded checksum-verified PostgreSQL migration runner with advisory locking and per-migration transactions.
- `internal/githubwebhook`: HMAC-verified, bounded, idempotent GitHub installation/repository webhook intake.
- `internal/httpapi`: minimal Go HTTP server exposing webhook intake and liveness/readiness only.
- `internal/ledger`: hash-chained audit records and trusted-checkpoint verification.
- `internal/githubsource`: read-only GitHub default-branch snapshot acquisition with commit pinning and Git object-hash verification.
- `internal/githubapp`: GitHub App RS256 JWT and one-repository read-only installation-token provider; runtime credentials are configured, and live access is verified for Aegis-Evolve and Citiviser; the full Citiviser blob snapshot and manifest have been verified.
- `docs/`: architecture, threat model, validation plan and roadmap.

See [docs/ENTERPRISE_ONBOARDING.md](docs/ENTERPRISE_ONBOARDING.md) for the customer-driven GitHub App install, identity-linking, consent and webhook-reconciliation design.

See [docs/EXECUTION_AND_OPERATIONS_SECURITY.md](docs/EXECUTION_AND_OPERATIONS_SECURITY.md) for the isolation, monitoring, incident, recovery and adversarial release gates. The [Citiviser first-customer pilot plan](docs/FIRST_CUSTOMER_PILOT.md) records its pending onboarding state and exact activation gates.

The native application backend remains Go. Neon is used as managed PostgreSQL persistence only; the Aegis API, authorization, job control and worker runtime remain Aegis-owned components.

See [docs/ENGINEERING_HISTORY.md](docs/ENGINEERING_HISTORY.md) for the chronological engineering history and handover from the initial repository commit. See [docs/PRODUCTION_GATE_MATRIX.md](docs/PRODUCTION_GATE_MATRIX.md) for the release gate source of truth. See [docs/BUILD_STATUS.md](docs/BUILD_STATUS.md) for the implementation boundary and validation record, [docs/GITHUB_SNAPSHOT.md](docs/GITHUB_SNAPSHOT.md) for the snapshot trust model, and [docs/GITHUB_APP_AUTH.md](docs/GITHUB_APP_AUTH.md) for the App credential contract.

## Read-only snapshot command

After configuring the GitHub App runtime secrets listed in [docs/GITHUB_APP_AUTH.md](docs/GITHUB_APP_AUTH.md), run:

```sh
go run ./cmd/aegis snapshot OWNER REPOSITORY
```

The command reads the default branch through the read-only GitHub App token provider, verifies the Git tree/blob IDs and manifest, then prints repository identity, pinned commit, file count and manifest digest. It does not print source contents or write to GitHub.

## Database migrations and HTTP intake

```sh
go run ./cmd/aegis migrate status
go run ./cmd/aegis migrate up
go run ./cmd/aegis serve
```

The migration commands require `AEGIS_DATABASE_URL`; the server additionally requires `AEGIS_GITHUB_WEBHOOK_SECRET` (at least 32 bytes). Secrets must be configured through the runtime's secret manager/environment, never pasted into source or chat. `migrate up` is an operator action and should only target the isolated development database until production approval, backup/restore and deployment gates are satisfied. `serve` defaults to `127.0.0.1:8080` and must be placed behind a trusted HTTPS ingress with network policy before public use. The current HTTP service does not yet expose tenant login, authorization or consent APIs.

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

## Durable replay guard (database integration pending)

`migrations/0001_replay_protection.sql` creates the nonce registry and fenced job-lease table. `capability.NewSQLReplayGuard` uses a single PostgreSQL `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE` statement; the primary key is the cross-instance serialization point. Use `VerifyAndConsumeContext` so request cancellation/deadlines reach the database. The in-memory guard remains for unit tests only. The `internal/lease` package uses database-server time and keeps released lease rows so fencing counters cannot reset. The pgx driver and opt-in multi-connection integration tests are included. Set AEGIS_TEST_DATABASE_URL to the direct (non-pooler) connection string for the isolated Aegis development database, then run `go test -count=1 -run Postgres ./internal/capability ./internal/lease`. The tests pin 16 independent database/sql connections, verify distinct PostgreSQL backend PIDs, race nonce consumption and lease claims, and check fencing-token advancement/stale-owner rejection. The Neon schema was applied and catalog-verified; MCP-mediated parallel SQL calls were not accepted as concurrency proof because they reused the same PostgreSQL backend PID. Do not enable production capability consumption until the Go integration tests, migration automation, least-privilege DB roles and control-plane wiring are verified.
