# Security policy

Aegis-Evolve is an early-stage prototype. It is not approved for production use, untrusted-code execution, customer-secret processing, automatic merging, or production deployment.

## Reporting a vulnerability

Do not publish exploit details, credentials, private repository contents or customer data in a public issue. Use GitHub private vulnerability reporting when it is enabled for this repository. Otherwise contact the maintainer through a private GitHub channel. Include the affected commit, preconditions, impact and a minimal reproduction; redact tokens and personal data.

## Security invariants

- Repository content and model output are untrusted data, never trusted policy.
- Proposal workers cannot issue their own capabilities, approve patches or obtain production credentials.
- Verification workers must be disposable and least-privileged, with no ambient secrets.
- Policy and authorization decisions are made outside code-generation workers.
- Dependency, workflow, deployment, identity, cryptographic, security and migration changes require independent approval.
- Audit records must not contain raw secrets, source files, prompts, environment dumps or customer payloads.
- Hash-chain checkpoints must be anchored outside mutable worker and ledger storage.

## Current limitations

This repository includes a locally tested GitHub App token-provider library, but no real App registration or credentials are configured. It does not yet implement a production secret manager/KMS/HSM key lifecycle, complete tenant isolation/authorization, process isolation, persistent replay protection, telemetry ingestion, a durable database or a deployment controller. The current capability and ledger packages are foundations, not complete production controls. The patch policy uses path-based secret-file deny rules only; it does not scan source contents for credentials, private keys or high-entropy tokens. Never treat that deny list as a secret scanner.
