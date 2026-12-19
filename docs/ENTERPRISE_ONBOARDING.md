# Enterprise repository onboarding and authorization design

## Decision

Customer onboarding must be initiated from the Aegis product, not by asking a customer to navigate to GitHub App settings and manually edit repository selection. Aegis will use GitHub's supported GitHub App installation and user-authorization flows, with a guided repository-selection and consent screen in Aegis.

The customer must still approve the GitHub App installation and choose the repositories in GitHub's own authorization UI. Aegis cannot bypass that security boundary. The product should orchestrate and verify the flow rather than ask customers to perform manual settings administration.

## Trust boundaries

- Aegis identity: authenticated by a configured OIDC identity provider. The canonical principal is the immutable `(issuer, subject)` pair; email and display name are not identity keys.
- GitHub identity: linked through the GitHub App user-authorization flow. Store the immutable numeric GitHub user ID, not only a mutable login.
- GitHub App installation: identified by the numeric installation ID and owner account ID/type, independently verified against GitHub.
- Repository: identified by immutable numeric repository ID plus owner/name for display and consistency checks.
- Consent: a separate, explicit Aegis authorization record. GitHub App installation alone never activates an Aegis tenant.

## Guided flow

1. **Start in Aegis.** An authenticated tenant owner starts `Connect GitHub`. Aegis creates a cryptographically random, single-use, short-lived state value bound server-side to the authenticated session, tenant, intended return route and CSRF context. Store only a hash of the state token.
2. **Redirect to GitHub.** Redirect to the public GitHub App installation URL with the opaque state value. GitHub presents its native account and repository-selection UI. Do not preselect all repositories. Keep the App permission request at Contents: read and Metadata: read for the read-only pilot.
3. **Use the OAuth callback path.** Configure GitHub App "Request user authorization (OAuth) during installation" and a fixed callback URL. GitHub documents that this redirects the installer to the callback URL; in this configuration a separate setup URL cannot be configured. The callback must validate and consume the one-time state before exchanging the authorization code.
4. **Do not trust callback parameters.** The `installation_id` query parameter is untrusted input. Exchange the authorization code for a GitHub App user access token, call `GET /user`, and verify that `GET /user/installations` includes the claimed installation. GitHub explicitly warns that a setup URL's `installation_id` can be spoofed and recommends verifying the installation against the installing user's access token. Do not accept an installation ID merely because it appears in a redirect URL.
5. **Verify repository authority.** Use the user access token to query the repositories accessible to that user for the installation (`GET /user/installations/{installation_id}/repositories`). Require the exact repository ID to appear and verify the user's repository permission is sufficient for the tenant's owner/approver role. Link the immutable GitHub user ID to the authenticated Aegis principal. If the required role cannot be established, stop and request an authorized organization/repository administrator; do not infer authority from email or repository visibility.
6. **Select an exact repository in Aegis.** Show only repositories returned by the verified installation/user-access query. The customer chooses one or more repositories explicitly. For each choice, resolve and persist numeric repository ID, owner ID/name, repository name, installation ID and current permission snapshot.
7. **Mint a narrowly scoped installation token.** Aegis requests an installation access token restricted to the selected repository ID and the minimum permission set. Validate the token response: exact repository identity, exact permission map, expiry within the expected lifetime, and no unexpected permissions. Do not store or log token values. Discard the temporary user access token after the authorization check unless a separately reviewed feature requires it; if retained, encrypt it in a secret manager and implement refresh/revocation.
8. **Present explicit Aegis consent.** Before activation, display the exact repositories, permissions, data categories, purpose, retention, permitted operations, prohibited operations, isolation model, and revocation consequences. The owner must affirmatively consent. Persist an append-only consent event bound to the OIDC principal, GitHub user ID, tenant, installation ID, numeric repository ID, owner/name, permission digest, policy digest, consent version and timestamp.
9. **Activate transactionally.** In one database transaction, create/verify principal linkage, owner membership, exact repository grant and consent event. Transition the tenant from `pending` to `active` only after all invariants pass. Re-read the committed records through the production authorizer before enabling any job.
10. **Verify the first operation.** Fetch a read-only snapshot pinned to a commit SHA; verify Git tree/blob object IDs and the SHA-256 manifest. Store the manifest and an audit receipt. No customer code executes in the onboarding path.

## Webhook reconciliation and revocation

- Enable the GitHub App webhook with a high-entropy secret and HTTPS endpoint. Verify `X-Hub-Signature-256` against the raw request body using constant-time comparison before parsing.
- Persist the `X-GitHub-Delivery` ID in a unique inbox table and make processing idempotent. Acknowledge only after durable receipt; process events asynchronously with bounded retries and dead-letter handling.
- Process `installation` lifecycle changes and `installation_repositories` added/removed events. These events are delivered to GitHub Apps by default; subscribe only to additional events actually required. The receiver must validate the documented `X-GitHub-Delivery` GUID, `X-GitHub-Event` and `X-Hub-Signature-256` headers. Installation-repository payloads include added/removed arrays and a repository-selection mode; preserve these separately and reconcile against GitHub rather than treating an event as the complete authority snapshot.
- On repository removal, installation suspension/deletion, or permission reduction, immediately suspend affected grants and reject new work. Reconcile with GitHub's authoritative installation/repository APIs before reactivation.
- On permission expansion, do not silently use the expanded authority. Continue requesting the exact minimum token scope and require explicit Aegis policy/consent review before enabling any new capability.
- Run periodic reconciliation to detect missed webhook deliveries. Webhooks accelerate detection; they are not the only source of truth.
- Maintain an append-only event history and a separate immutable/trusted audit checkpoint. Never reactivate a grant from a stale webhook or stale cache.

## State machine

`pending` → `install_started` → `installation_verified` → `github_identity_linked` → `repository_selected` → `consent_pending` → `active`

Any failed or expired step returns to a safe pending state. Revocation or installation loss transitions an active tenant/repository grant to `suspended` or `revoked`; no state transition may skip owner identity, exact repository binding, explicit consent or successful authorization re-read.

## API boundary (proposed; not yet implemented)

- `POST /v1/tenants/{tenant}/github/installations` — create one-time onboarding state and return the GitHub installation URL.
- `GET /v1/integrations/github/callback` — validate state, exchange authorization code, verify installer/installation association, persist verified installation metadata.
- `GET /v1/tenants/{tenant}/github/repositories` — return only verified repositories available to the linked approver.
- `POST /v1/tenants/{tenant}/repositories` — bind selected numeric repository ID to the tenant, pending consent.
- `POST /v1/tenants/{tenant}/repositories/{repository_id}/consent` — append consent and transactionally provision the grant.
- `POST /v1/webhooks/github` — verify signature, persist delivery inbox record and enqueue reconciliation.
- `DELETE /v1/tenants/{tenant}/repositories/{repository_id}/grant` — revoke grant and invalidate work authorization.

All routes require authenticated OIDC identity, CSRF protection where browser sessions are used, strict request schemas, rate limits, idempotency keys for mutations, audit receipts, and fail-closed database authorization. The route names are design targets, not existing endpoints.

## Non-negotiable security tests

- Spoofed, replayed, expired, cross-session or cross-tenant `state` is rejected.
- Spoofed `installation_id`, wrong installer, wrong installation account, wrong app ID and mismatched GitHub user are rejected.
- User without required repository authority cannot provision owner membership or consent.
- Wrong repository ID, owner ID/name, installation ID or permission digest is rejected.
- Extra or missing token permissions, multiple repositories, expired token and wrong repository token are rejected.
- Duplicate webhook deliveries are idempotent; invalid signatures, oversized bodies and unknown event schemas are rejected safely.
- Repository removal, installation suspension/deletion and permission reduction revoke or suspend access before new work is accepted.
- Consent and grant are atomic; any partial failure leaves the tenant inactive.
- Cross-tenant access, revoked membership, revoked consent and stale authorization caches fail closed.

## Current status

- The Aegis GitHub App installation and exact read-only token scope are live-verified for Citiviser.
- A full Citiviser snapshot is verified for commit `9ed410296f697d8681e8d9ed9501485a65ba5534`, 510 files, 9,550,771 bytes, manifest SHA-256 `352c55673bd30b836d1878bc5ba54353db9977e39d9d0235b2c4fd94432b4efd`.
- The tenant remains `pending`; no trusted identity adapter, GitHub user authorization callback, owner membership, explicit consent or live repository grant exists yet. A bounded webhook receiver, normalized durable inbox and minimal HTTP service are implemented locally, but the receiver is not deployed, migration 0005 is not applied, and no reconciliation worker exists.
- The design is provider-neutral for OIDC. A production identity provider and its domain/issuer configuration must be selected before implementation; do not hard-code an assumed provider.
- No repository code has been executed. No write, pull request, merge, deployment or production-data access is enabled.

## Primary references

- [GitHub App installation URL and state parameter](https://docs.github.com/en/apps/sharing-github-apps/sharing-your-github-app)
- [GitHub App setup URL and installation ID spoofing warning](https://docs.github.com/en/apps/creating-github-apps/registering-your-github-app/about-the-setup-url)
- [GitHub App registration and OAuth-during-installation behavior](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)
- [GitHub App installation access tokens and exact repository/permission scoping](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation)
- [GitHub App installation/user repository access endpoints](https://docs.github.com/en/rest/apps/installations)
- [GitHub webhook signatures and delivery headers](https://docs.github.com/en/webhooks/webhook-events-and-payloads)
