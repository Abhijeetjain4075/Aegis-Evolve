# Architecture baseline

## Operating model

Aegis-Evolve is a controlled software-change system. The model proposes a change; it does not own authorization, verification policy, merge rights or deployment credentials.

## Trust zones

1. **Tenant and identity plane** — authenticates the customer, GitHub installation and repository authorization.
2. **Control plane** — records consent, policy version, immutable base commit, job state, quotas and approval requirements.
3. **Untrusted proposal workers** — inspect a fixed snapshot and return a patch; they receive no long-lived credentials, production secrets or unrestricted network.
4. **Verification fabric** — disposable workers run policy-selected checks against a frozen snapshot and patch. Their self-reported results are not trusted.
5. **Independent policy/evidence verifier** — validates patch scope, test identity, artifact digests, policy version, runner identity, resource budgets and attestations.
6. **Delivery controller** — creates reviewable branches or PRs using a narrow GitHub App token. Merge and deployment are separate capabilities.
7. **Audit/governance plane** — stores evidence references, policy decisions, approvals, revocations and trusted checkpoints.

## Separation invariants

- Proposal workers cannot mint capabilities.
- Verification workers cannot approve patches or modify policy.
- The policy engine cannot execute repository code.
- Model output is never authorization.
- No worker receives a token that permits both arbitrary repository writes and production deployment.
- Human approval binds to the exact repository, base commit, patch digest, policy version and action.

## Initial implementation boundary

The implementation now includes Go libraries for repository path validation, content-addressed manifests, patch-risk classification, Ed25519 capability claims, hash-chained audit records, immutable GitHub snapshots, a GitHub App token provider, PostgreSQL replay/lease adapters, a tenant-control-plane schema and a fail-closed SQL repository authorizer. The tenant schema and authorizer are connected to the isolated Neon development database only at the schema/catalog level; the native API, trusted identity adapter, consent/grant provisioning workflow, durable audit writer, sandbox, telemetry service and deployment provider are not yet implemented.

## Target data flow

```text
GitHub installation
       |
       v
Identity + tenant authorization
       |
       v
Immutable repository snapshot ---> provenance / license inventory
       |
       v
Untrusted proposal worker ---> patch proposal
       |
       v
Independent policy engine ---> deny / approval / eligible
       |
       v
Disposable verification worker
       |
       v
Independent evidence verifier
       |
       v
Review-only GitHub delivery
       |
       v
Human-owned merge decision
       |
       v
Separate release authorization
```

## Production prerequisites

Before a hosted pilot: GitHub App identity verification; tenant-bound authorization; KMS/HSM-backed signing keys and rotation; distributed one-time nonce consumption; immutable snapshot acquisition; worker isolation and egress controls; secret isolation; signed provenance; durable append-only audit storage with external checkpoints; migration-safe release orchestration; quotas; incident response; backup/restore; and tenant retention/deletion controls.
