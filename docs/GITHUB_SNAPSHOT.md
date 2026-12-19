# Read-only GitHub repository snapshot adapter

## Purpose

`internal/githubsource` retrieves a bounded, read-only snapshot of a GitHub repository's default branch. It resolves the branch once, pins all subsequent reads to immutable Git object IDs, and returns a content-addressed `manifest.Manifest` tied to the GitHub repository ID and commit SHA.

The adapter does not create branches, modify repository contents, create pull requests, or execute source code.

## Request sequence

1. Validate owner/repository syntax.
2. Ask an injected `TokenSource` for an installation token scoped to that owner/repository.
3. Read repository metadata and verify the returned repository ID/full name.
4. Resolve `refs/heads/<default-branch>` and verify the returned ref identity and commit object type.
5. Fetch the commit object and verify that its SHA matches the resolved ref.
6. Fetch the recursive tree using the commit's immutable tree SHA.
7. Reject truncated results and enforce hard-capped tree/file/byte/response budgets.
8. Reconstruct every Git tree object from the recursive response, including nested tree IDs, and verify the reconstructed root tree SHA against the commit's tree SHA.
9. Fetch blob objects by immutable blob SHA, decode base64, verify size and recompute each Git blob object ID.
10. Build and verify the SHA-256 manifest against the downloaded bytes.

The complete tree is structurally and cryptographically checked before source blob fetching begins. The tree serializer's output is independently compared with Git's own `git mktree` implementation in tests.

## Operator command

After setting the GitHub App runtime secrets, run:

```sh
go run ./cmd/aegis snapshot OWNER REPOSITORY
```

The command verifies the returned repository name, manifest repository/commit binding, file bytes and Git tree identifier, then prints only the repository identity, default branch, pinned commit/tree IDs, file count, total bytes and manifest digest. It never prints repository file contents or writes changes to GitHub.

## Trust and permissions

The repository contains a locally tested GitHub App token provider in internal/githubapp. It implements the TokenSource interface and requests a token narrowed to one repository with Contents: read and Metadata: read only. On 2026-12-19, the live App installation and exact repository-scoped read-only token were verified for both Aegis-Evolve and Citiviser; a full Citiviser snapshot was completed and its manifest verified. For this adapter, grant no write permissions. Expected repository permissions are:

- Contents: read-only.
- Metadata: read-only.

Do not inject a personal access token with broader rights merely to make a test pass. Do not log installation tokens. Do not save them in the snapshot, manifest, audit ledger or build artifacts.

The snapshot adapter validates token syntax and receives its token through an interface. The companion App provider verifies the configured installation ID/account and checks the returned token's repository and permissions. Neither package implements tenant consent, proof of repository ownership, token revocation monitoring or tenant-to-repository authorization. Those remain identity/control-plane responsibilities.

## Origin and network controls

- Production HTTPS requests are restricted to `api.github.com.
- HTTP is accepted only for loopback test servers.
- Redirects are never followed.
- Requests have a bounded timeout and response-body limit.
- Repository identifiers, branch ref segments and object paths are URL-escaped.
- API errors do not include response bodies, which may contain sensitive server data.

GitHub Enterprise is intentionally not enabled by this implementation. Supporting GHE requires an explicit allow-listed origin and separate review; do not weaken the host restriction to accept arbitrary HTTPS domains.

## Snapshot limits

Default hard ceilings: 4,096 recursive tree entries, 1,024 regular files, 8 MiB per blob, 64 MiB total blob content, and 16 MiB per JSON API response. The file-count ceiling is independent of patch policy limits; patch proposals remain separately bounded. Callers may lower these limits but cannot raise them above the code's hard ceilings.

A repository larger than the configured bounds is rejected rather than partially snapshotted. Before blob downloads, the adapter reports tree-advertised file count, aggregate bytes and largest blob against the configured budget; these metadata estimates are checked again against actual blob responses during acquisition. A truncated GitHub tree response is always rejected; the adapter does not silently continue with incomplete provenance.

## Refused Git object types

- Symlinks (`120000`).
- Submodules/gitlinks (`160000`).
- Any non-regular file mode.
- Git LFS pointer files (rejected by the manifest builder until an explicit trusted hydration path exists).
- Unsafe, non-ASCII, aliased or colliding paths, including `.git` metadata paths.
- Missing directory ancestors, empty/unreferenced directories, and tree path collisions.

These rules are intentionally stricter than Git itself. A later compatibility feature must not silently weaken them.

## Current limitations

- Only GitHub.com REST API is enabled; GitHub Enterprise is not.
- Only the default branch can be fetched; callers cannot select arbitrary tags/commits yet.
- No pagination fallback or non-recursive tree fallback exists. A truncated response fails closed.
- Blob fetches are sequential; no parallel fetch scheduler, bounded concurrency, retry policy, or rate-limit backoff is implemented.
- TokenSource is injected. A GitHub App installation-token provider exists, is locally mock-tested and has passed live read-only snapshot verification against the Aegis-Evolve and Citiviser repositories. This does not establish tenant consent or tenant authorization.
- Installation tokens are capped at 16 KiB, requests are bounded by a client timeout, and redirects are disabled.
- The adapter does not materialize files onto disk, run package managers, build the project, or execute tests from the repository.
- Git SHA-1 object IDs are integrity-checked to Git's existing object format; the additional file manifest uses SHA-256. This is not a claim that SHA-1 is collision-resistant for arbitrary attacker-chosen files.
- Snapshot content integrity is checked, but provenance/licensing analysis and secret-content scanning are separate future stages.

## Reproducible tests

```sh
go test -v ./internal/githubsource
go test -run '^$' -fuzz FuzzValidateBranch -fuzztime 10s ./internal/githubsource
```

Tests use local `httptest` servers and a local bare Git repository. They do not use a real customer token or access a private customer repository.
