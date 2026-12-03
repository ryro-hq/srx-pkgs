# Releases and recovery

Core releases use a verified SemVer tag pointing to a commit on main. Catalog
releases use `catalog-<full-commit-sha>` after both pinned userspaces qualify every
matrix entry. Documentation-only changes do not publish catalog releases. Older
published snapshots and source pins are retained without rewriting history.

Build jobs have read permissions. The final trusted publication job downloads the
qualified artifacts, verifies SHA256, attaches license files and SPDX SBOMs,
requires a successful Grype report, and requests GitHub OIDC provenance and SBOM
attestations using the pinned `actions/attest` action. Releases are published as
immutable assets. A workflow file alone is not evidence that a release was qualified.

Before using a downloaded artifact, verify its checksum and expected repository
and workflow identity, for example:

```sh
gh attestation verify FILE --repo ryro-hq/srx-pkgs \
  --signer-workflow ryro-hq/srx-pkgs/.github/workflows/catalog.yml
```

The publisher exports `sha256:DIGEST.jsonl` attestation bundles and a
`trusted_root.jsonl` snapshot and verifies both provenance and SPDX predicates
using those files before publication. To verify a retained artifact offline:

```sh
gh attestation verify FILE --repo REPOSITORY \
  --bundle sha256:DIGEST.jsonl --custom-trusted-root trusted_root.jsonl \
  --signer-workflow REPOSITORY/.github/workflows/WORKFLOW.yml \
  --source-digest EXPECTED_COMMIT --deny-self-hosted-runners
```

Use `--predicate-type https://spdx.dev/Document` to check the SPDX binding as well.
Obtain and retain trust roots through a trusted channel before disconnecting;
shipping roots alongside an untrusted artifact does not itself establish trust.
The artifact digest, issuer and expected signer workflow must all match.

## Publish to the HTTPS artifact cache

Keep the repository variable `CATALOG_CACHE_ENABLED` unset until `.syrox-core`
points to a reviewed core supporting both `srx catalog authorize-artifacts
--cache-output` and `srx catalog sign-artifacts`, the catalog locks are checked
with that core, and the release matrix can be qualified again. Do not publish
older bundle formats as current
cache entries. Configure and protect the `catalog-publication` environment
with a main-only deployment policy and required review. Set:

| Name | Kind | Purpose |
| --- | --- | --- |
| `CATALOG_CACHE_ENABLED` | Repository variable | Set `true` to require cache publication as part of the release. |
| `CATALOG_CACHE_PUBLIC_KEY_HEX` | Environment variable | Reviewed raw Ed25519 public key: 32 bytes in lowercase hex. Distribute it independently to consumers. |
| `CATALOG_CACHE_SIGNING_KEY_PEM` | Environment secret | Dedicated, unencrypted Ed25519 PKCS#8 PEM key, available only to the signing step. |
| `CATALOG_CACHE_WRITE_ORIGIN` | Environment variable | Bare HTTPS origin of the create-only writer, no trailing slash. |
| `CATALOG_CACHE_READ_ORIGIN` | Environment variable | Bare HTTPS origin that serves the objects to clients, no trailing slash. |
| `CATALOG_CACHE_WRITE_TOKEN` | Environment secret | Bearer credential allowing conditional creation under the two digest prefixes and no overwrite or delete. |
| `CATALOG_IMMUTABILITY_READ_TOKEN` | Environment secret | Repository-scoped credential with Administration **read** for the live immutable-release check if the job token cannot read it. |

The writer must enforce `If-None-Match: *` on authenticated PUTs under
`/objects/sha256/<digest>` and `/results/sha256/<digest>`. Return `201` or `204`
on creation and `412` if the path already exists. The unauthenticated read
origin must return the exact stored bytes with `200`, no redirect or content
encoding, and make them readable immediately. If using a CDN, do not cache
negative results in a way that hides new entries from the readback check.
Require HTTPS and avoid giving the writer credential permission to purge or
replace existing bytes.

The workflow revalidates the qualified release before exporting data. GitHub
attestations still cover the original release archive. `srx catalog sign-artifacts`
checks the private key against the reviewed public key and signs the exact
`artifacts.json` bytes. The descriptor and its detached `artifacts.sig` are
attached to the draft, then the workflow uploads all objects before manifests
and verifies their public readback. Only then does it publish the immutable
release. A failed upload, redirect or conflicting readback leaves a draft.
Inspect failures before retrying; identical cache files may be reused, but
never overwrite a cache entry or change an immutable release.

For a mirror, copy the two digest trees or regenerate them from the exact
catalog snapshot and attested bundles with `srx catalog authorize-artifacts
--cache-output`. Compare the regenerated descriptor with the signed release
asset before using the existing signature. The mirror needs no signing key.
For a disconnected host, transfer the exported cache directory or the attested
bundles, along with the signed descriptor and matching locked catalog.
Provision the trusted keys and any revocations
separately before running `srx build ... --offline` or `srx run ... --offline`. For key
rotation, distribute the replacement public key before switching the CI
secret; if the old key is compromised, revoke it in consumer trust policy and
disable publication until the protected credentials have been replaced.

If a release or account is compromised: revoke the relevant App installation/key
and active tokens, restrict publishing, preserve Actions runs/audit logs and hashes,
assess source and Store exposure, publish a GitHub Security Advisory identifying
exact affected/fixed identities, then rebuild and attest a replacement through the
normal queue. Do not silently replace an immutable release or remove retained lock
history. Tell operators explicitly how to identify and remove affected cached or
installed bytes. Never claim that an updater or bot can recall those bytes.

`@fullzer4` currently administers repository access and security reports. Access
escalation needs a documented maintainer decision, MFA readiness and least privilege.
Review access quarterly and after role changes. A second independent write reviewer
and periodic recovery exercises remain explicit human follow-ups.
