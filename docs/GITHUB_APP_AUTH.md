# GitHub App authentication and installation-token provider

## Purpose and status

`internal/githubapp` implements the token-issuance side of the read-only GitHub snapshot flow. It signs a short-lived GitHub App JWT, verifies that the requested repository belongs to the configured installation, requests an installation token scoped to exactly one repository, validates the returned permissions/repository list/expiry, and caches the token briefly in process memory.

It implements the snapshot adapter's `githubsource.TokenSource` interface. The App is not yet registered/configured in the user's GitHub account, and no real private key, App ID/Client ID or installation ID has been configured in the Lightning environment. The end-to-end integration tests use generated test keys and a local mock HTTP server.

This package is a foundation, not a complete identity or tenant-authorization service.

## Minimum GitHub App configuration

Create a dedicated GitHub App for Aegis-Evolve. For the initial read-only snapshot milestone, grant only:

| Permission | Level | Reason |
|---|---|---|
| Repository contents | Read-only | Read Git objects and file contents |
| Metadata | Read-only | Identify the repository and installation |

Do not grant Contents: write, Pull requests: write, Actions, Administration, Secrets, Deployments, Checks: write, or organization administration for this milestone. Do not subscribe to webhook events unless a later feature has a documented need.

Install the App only on the repository/repositories that Aegis-Evolve is explicitly authorized to inspect. The token endpoint request further narrows each generated token to one repository.

## Runtime secrets

`NewFromEnvironment` reads these runtime-injected environment variables:

| Variable | Value |
|---|---|
| `AEGIS_GITHUB_APP_ISSUER` | Numeric App ID or GitHub App Client ID |
| `AEGIS_GITHUB_INSTALLATION_ID` | Numeric installation ID for the intended GitHub account/organization |
| `AEGIS_GITHUB_APP_PRIVATE_KEY_PEM` | Full PEM contents of the App's RSA private key |

Configure these through Lightning Studio's secret/environment settings or a dedicated secret manager. Do not commit the PEM, put it in a `.env` file, pass it as a command-line argument, paste it into this chat, or include it in logs/artifacts. App and installation identifiers are not private keys, but should still be deployment settings rather than source constants.

The token source rejects absent variables, malformed IDs, non-RSA keys, RSA keys below 2048 bits, malformed/ambiguous PEM input, and untrusted API origins. It does not print or return secret values in error messages. Token validation deliberately does not assume the historical 40-character token format: GitHub began rolling out a stateless installation-token format in April 2026, and this code accepts variable-length printable values within a 16 KiB safety ceiling.

The CLI command aegis snapshot OWNER REPOSITORY uses NewFromEnvironment automatically. The constructor loads a PEM value into process memory. A future hosted production control plane should obtain the key from a KMS/HSM or workload secret manager, support key rotation/revocation, and never persist private key material in the database.

## Authentication sequence

1. Validate the owner/repository selector.
2. Generate an RS256 JWT with `iss` set to the numeric App ID or Client ID, `iat` set approximately 60 seconds in the past, and `exp` nine minutes ahead.
3. Call `GET /repos/{owner}/{repo}/installation` with the App JWT.
4. Verify the returned installation ID equals the configured installation ID and the account login equals the requested owner.
5. Call `POST /app/installations/{installation_id}/access_tokens` with:
   - `repositories: [requested_repository]`
   - `permissions: {contents: "read", metadata: "read"}`
6. Require the token-creation response to include exactly the requested repository, exactly the requested read-only permissions, a syntactically valid token, and a bounded lifetime.
7. Cache the token in memory, keyed by case-insensitive owner/repository, until the safety window before expiry. Concurrent requests for the same repository share one in-flight mint operation.
8. Return the token only to the caller; the snapshot adapter sends it as a bearer token to GitHub REST.

GitHub documents RS256 JWTs with an `iat` recommendation of 60 seconds in the past and an `exp` no more than 10 minutes in the future. The installation-token API supports narrowing a token by repository and permissions; installation tokens expire after one hour. This implementation uses a nine-minute JWT expiry and allows a small tolerance around the one-hour installation-token lifetime. See the official [JWT generation documentation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app) and [installation authentication documentation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation).

## Safety properties implemented

- Only `api.github.com` is accepted for production HTTPS; HTTP is loopback-test-only.
- HTTP redirects are never followed, preventing App JWT or installation-token forwarding to another origin.
- Requests have an upper-bounded timeout and response-body size.
- Requests pin X-GitHub-Api-Version: 2026-03-10.
- App JWT uses RSA PKCS#1 v1.5 with SHA-256 (`RS256`).
- Both RSA PKCS#1 and PKCS#8 PEM formats are accepted, with a minimum 2048-bit modulus.
- App installation ID and account owner are verified before minting an installation token.
- Token request names exactly one repository and only requests Contents: read and Metadata: read.
- Token response is rejected if permissions are broader, repository list differs, or expiry is invalid, too short or too long.
- A singleflight mechanism prevents multiple simultaneous token mints for one owner/repository.
- Cache is bounded to 256 repositories and prunes expired entries.
- Runtime secret values are not emitted in logs or errors.

## Limitations and production gates

- No real App registration or live installation has yet been tested.
- The code trusts the runtime-provided App issuer, installation ID and private key. The broader identity plane must independently verify the GitHub App installation, tenant consent, repository ownership and tenant-to-repository authorization.
- The token cache is process-local and volatile. A deployment restart drops it; no persistent token storage is used.
- Token revocation is not actively polled. Cache retention is bounded by token expiration and a 90-second refresh safety window.
- The token source does not prove that the human requesting a snapshot has authority over the corresponding tenant.
- The App currently has no write permission. PR creation and any later write functionality must use a separate, separately authorized credential scope and action path.
- GitHub Enterprise is not enabled. Add it only through an explicit hostname allow-list and a new security review.

## Local validation

```sh
go test -v ./internal/githubapp
go test -race ./internal/githubapp
```

The tests generate temporary RSA keys, locally mock the GitHub REST endpoints, verify the JWT signature and claims, and integrate the token source with `internal/githubsource`. They do not require a real GitHub App secret or access any private customer repository.
