# Execution and operations security gates

**Status:** design and acceptance criteria; no untrusted repository execution or production operations are enabled.

## 1. Untrusted repository execution

Repository files, build scripts, package lifecycle hooks, tests, compiler plugins, generated code, model output and dependency metadata are hostile inputs. Static scanning and prompt instructions are not containment.

### Required execution boundary

- Run each proposal/verification job in a disposable microVM (preferred) or a separately hardened worker host with a reviewed isolation profile. A normal container sharing the host kernel is not an equivalent assurance level.
- The worker receives only a content-addressed, immutable snapshot and a bounded patch input. Never mount the host workspace, Docker socket, cloud metadata socket, SSH agent, home directory, runtime credentials, signing keys or production secrets.
- Use a read-only minimal root filesystem; a per-job scratch filesystem with explicit size limits; no host PID/IPC/network namespaces; no privilege escalation; no ambient Linux capabilities; non-root UID; syscall filtering; mandatory access control where available; and process, memory, CPU, disk, file-descriptor and wall-clock limits.
- Default to no network. If a task demonstrably requires dependency retrieval, use a separate dependency-fetch stage with a content-addressed allowlist/proxy, pinned checksums and redirect/DNS/IP validation. The execution VM must not receive unrestricted egress.
- Do not trust a worker's self-reported test status. The control plane independently binds runner image digest, snapshot digest, patch digest, policy version, command-set digest, exit status and artifact digests into a signed execution receipt. Every downstream side-effect store must reject a fencing token lower than the highest token already accepted for that job and verify the lease is still active; merely carrying a token in memory is not enforcement.
- Destroy the VM and ephemeral credentials after the job. Preserve only explicitly approved, bounded artifacts and redacted logs.

### Current runtime capability observation

The connected development host reports Docker Engine 28.0.1 with seccomp and cgroup namespace security options; no container images were cached. Bubblewrap 0.9.0 is present, but unprivileged user-namespace creation failed (unshare -Ur was denied), and /dev/kvm is unavailable. These observations do **not** establish a hostile-code sandbox. Do not execute repository-supplied code on this host. A separate microVM-capable runner environment and escape/egress tests are required.

### Isolation acceptance tests

Test filesystem traversal and mount visibility; host process and namespace discovery; /proc, /sys, device and metadata access; syscall escape attempts; process-tree and fork bombs; memory/CPU/disk exhaustion; DNS rebinding; IPv4/IPv6 loopback, link-local and cloud metadata targets; redirects; proxy bypass; secret discovery; cross-job and cross-tenant cache/artifact access; VM teardown; and cancellation during startup, execution and teardown. Every test must prove the host and another tenant remain inaccessible.

## 2. Security monitoring and audit

### Required event envelope

Every security-relevant event should include: event schema version, event ID, server timestamp, authenticated actor and tenant IDs, job/repository IDs, action, decision, reason code, policy version, source commit/snapshot digest, patch digest where applicable, runner identity, trace/correlation ID, approval reference, capability JTI hash (not the raw token), and outcome. Use stable enumerated event types and bounded metadata.

Never log access tokens, private keys, raw capabilities, cookies, authorization headers, secret values, full environment dumps, or unredacted source files. Prefer allowlisted structured fields over generic object serialization. Redaction must happen before data leaves the process.

### Tamper evidence

The existing Go ledger builds a hash chain and can compare it with an external checkpoint. Production requires a durable append-only store, strict role separation, signed checkpoints, and checkpoint publication to a separately administered immutable/WORM destination. A database trigger alone is not tamper-proof against its owner. Alert on sequence gaps, hash mismatch, stale/missing checkpoints, unexpected retention changes and checkpoint publication failures.

### Minimum alerts

- Invalid signature, audience, tenant, repository, base-commit or policy binding.
- Replayed capability, lease contention spikes, stale fencing token use and cross-tenant access denial.
- Unexpected GitHub permission/scope changes or token minting failures.
- Sandbox startup/teardown failure, egress denial bursts, resource-limit termination and suspicious process behavior.
- Policy/approval bypass attempts, protected-path changes, evidence mismatch and artifact digest mismatch.
- Audit append/checkpoint failure, clock skew, backup failure, restore failure and abnormal data deletion.
- Rate, concurrency, queue-age, per-tenant resource and cost thresholds.

Alert payloads must contain trace IDs and safe references, not secret-bearing data.

## 3. Incident response

1. **Triage:** assign incident ID/severity; preserve alert, trace, audit checkpoint, job receipt and affected immutable digests.
2. **Contain:** pause affected tenant/job queues; revoke active capabilities and worker leases; disable the affected runner pool; block egress; revoke narrow GitHub installation tokens where applicable. Do not destroy evidence.
3. **Scope:** identify tenants, repositories, snapshots, patches, artifacts, credentials and time window affected. Compare local ledger tails with independently anchored checkpoints.
4. **Eradicate:** rebuild workers from reviewed immutable images; patch the exploit path; rotate/revoke exposed credentials through the approved secret manager; invalidate cached sessions/tokens.
5. **Recover:** restore only from verified backups; replay only idempotent operations with explicit deduplication; require human approval before reopening delivery.
6. **Learn:** preserve a post-incident timeline, root cause, blast radius, control failures, detection/containment times and regression tests. Do not put secrets or exploit payloads into broadly visible incident notes.

An operator runbook must identify on-call owner, escalation contacts, credential revocation owners, tenant notification requirements and legal/privacy retention constraints before a pilot.

## 4. Deployment, backup, recovery and rollback

- Separate development, staging and production projects/credentials. Use isolated database branches/projects for tests; never point test jobs at production data.
- Use expand/contract schema changes: additive schema first, deploy backward-compatible readers/writers, backfill with checkpoints, validate invariants, then remove obsolete schema in a later release.
- Pin source commit, build image digest, dependency lock state, migration checksum and configuration version for every deployment.
- Require CI, static analysis, secret/dependency scans, migration dry-run, integration tests, signed build provenance, reviewed change, staged canary and explicit release approval.
- Back up database data and required object artifacts with encryption, access separation, retention policy and independent integrity checks. Branching is not a backup.
- Define RPO/RTO from actual business requirements; do not invent targets. Run scheduled restore drills into an isolated environment and verify row counts, tenant isolation, foreign keys, ledger chains, external checkpoint match, artifact digests and application smoke tests.
- Rollback is a tested procedure, not simply reverting a commit. Separate application rollback from database/data rollback and external side effects. Prefer forward-fix for irreversible or non-backward-compatible data changes. Record who approved each recovery action.

### Release/restore evidence

Retain immutable release manifests, migration logs, backup IDs/checksums, restore logs, integrity reports, canary metrics, rollback decision and final service state. A successful backup job without a successful restore drill is not recovery evidence.

## 5. End-to-end adversarial release gate

The full suite must exercise the real identity, database, worker isolation, evidence verifier, audit store and GitHub delivery boundary—not only mocks.

| Area | Adversarial scenarios | Required oracle |
|---|---|---|
| Identity/tenant | forged tenant ID, revoked consent, wrong installation, cross-tenant cache key | request denied before data access |
| Replay/concurrency | same JTI from many connections/processes, duplicate job claim, stale lease holder | one nonce consumer; one active lease; monotonically increasing fence |
| Snapshot/patch | path aliases, symlink/submodule, blob substitution, oversized tree, protected files | immutable snapshot and policy reject unsafe input |
| Worker isolation | host/metadata access, syscall escape, network bypass, fork/memory/disk exhaustion | host and other tenants remain inaccessible; bounded termination |
| Evidence | forged exit status, swapped artifact, stale runner image, policy downgrade | verifier rejects any digest/provenance mismatch |
| Audit | event mutation/deletion, tail truncation, checkpoint replay, append outage | external anchor detects tampering; fail closed or durable queue policy is explicit |
| Deployment | partial migration, failed canary, stale binary, config drift | automated stop/rollback or forward-fix path preserves invariants |
| Recovery | corrupted backup, partial restore, missing object artifact, tenant-boundary leak | restore drill detects corruption and meets approved RPO/RTO |
| Incident | key compromise, tenant isolation incident, runner escape simulation | containment and revocation runbook completes with preserved evidence |

A release candidate is blocked by any unresolved critical/high issue, unverified isolation boundary, missing external audit anchor, failed restore drill, unbounded execution path, replay/lease race, evidence forgery acceptance or tenant-boundary violation.

## 6. Current implementation boundary

Implemented in this work slice: PostgreSQL SQL adapters for atomic capability replay consumption and fenced job leases, plus schema migration and contract tests.

Not yet implemented or live-verified: database driver/connection and migration runner, multi-connection PostgreSQL integration tests, durable audit persistence/checkpoint publication, telemetry pipeline and alert routing, microVM runner, evidence attestation/verifier, deployment controller, backup/restore automation, incident-response automation and end-to-end adversarial environment. This document is a design/acceptance contract, not proof those controls exist.
