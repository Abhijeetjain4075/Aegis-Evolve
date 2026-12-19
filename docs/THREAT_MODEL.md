# Threat model — initial baseline

## Assets

GitHub installation and repository identity; tenant authorization and consent; source snapshots, patches and artifacts; signing keys and installation tokens; secrets, telemetry and personal data; policies, approvals, evidence and checkpoints; release controls, production data and availability.

## Adversaries and untrusted inputs

Malicious repository contributors; prompt injection in source, READMEs, issues, tests and fixtures; compromised models, workers, dependencies or package scripts; cross-tenant attackers; compromised CI runners, verifiers, artifact stores or GitHub integrations; operator error, stale policy, replay and partial infrastructure failure.

## Priority threats

| ID | Threat | Required control |
|---|---|---|
| T-01 | Cross-tenant data/cache access | Tenant-scoped keys, authorization at each boundary, isolation tests |
| T-02 | Prompt injection influences worker | Treat repository text as data; tool allowlists; independent policy |
| T-03 | Sandbox escape or secret exfiltration | Disposable microVM, no ambient secrets, restricted egress, quotas |
| T-04 | Capability replay or escalation | Ed25519, short TTL, exact audience/scope, durable nonce store |
| T-05 | Symlink, submodule or path alias escape | Immutable snapshot, reject unsupported modes, path collision checks |
| T-06 | Forged test result or substituted artifact | Independent runner, content digests, signed provenance, external verifier |
| T-07 | Malicious dependency or lifecycle script | Provenance, lockfile review, isolated installs, egress policy |
| T-08 | Policy/workflow weakened by patch | Protected paths, CODEOWNERS, separate approval |
| T-09 | Audit rewrite or tail truncation | Externally anchored checkpoints, append-only/WORM storage |
| T-10 | Rollback fails after data/schema change | Expand/contract migrations, compatibility windows, restore drills |
| T-11 | Telemetry leaks personal data/secrets | Minimize, redact, consent, retention and deletion controls |
| T-12 | Resource exhaustion and cost abuse | Per-tenant quotas, CPU/memory/disk/time/network limits |

## Important boundaries

- Repository content and model output are untrusted.
- A process-local replay guard is not a distributed replay defense.
- A hash chain without an external checkpoint cannot prove that its tail was not deleted.
- Passing tests are evidence about tested behavior, not proof of correctness.
- Code rollback does not reverse database writes, messages, payments or infrastructure side effects.

## Prototype scope

The prototype does not yet provide remote execution, customer tenancy, telemetry collection, deployment, production rollback or a security guarantee. These are target controls until implemented and verified.
