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

The publisher exports `attestations.jsonl` attestation bundles and a
`trusted_root.jsonl` snapshot and verifies both provenance and SPDX predicates
using those files before publication. To verify a retained artifact offline:

```sh
gh attestation verify FILE --repo REPOSITORY \
  --bundle attestations.jsonl --custom-trusted-root trusted_root.jsonl \
  --signer-workflow REPOSITORY/.github/workflows/WORKFLOW.yml \
  --source-digest EXPECTED_COMMIT --deny-self-hosted-runners
```

Use `--predicate-type https://spdx.dev/Document/v2.3` to check the SPDX binding as well.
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
Retry the failed publication job with the same qualified payload. It resumes the
draft for the exact commit, verifies both attestation predicates, compares every
asset digest and uploads only missing assets. A conflicting asset or changed
trust-root snapshot stops the retry for operator review. Keep repository release
immutability enabled and the deployment environment protected. After promotion
the job checks the published release ID, immutable status and tag commit with its
job token. Withhold distribution if that check fails.

### Add a second release to a running mirror

1. Keep the first release's signed descriptor, cache entries and client
   configuration available. Stage the second release separately. Verify its tag,
   payload checksum, provenance and SPDX attestations against your trusted roots
   and expected commit, then extract the verified payload into `evidence`.
2. In a fresh staging directory beside the matching `srx-pkgs` checkout, use
   its pinned core to regenerate the descriptor and cache. Here `release-assets`
   holds the two signed metadata
   assets from the second release. Verify their publisher against the key you
   provisioned independently before distributing them.

   ```sh
   srx catalog authorize-artifacts ../srx-pkgs --release evidence/manifest.json \
     --evidence evidence --output evidence/artifacts.json --cache-output next-cache
   cmp evidence/artifacts.json release-assets/artifacts.json
   bash ../srx-pkgs/.github/scripts/catalog-cache.sh publish next-cache
   ```

   Configure the script with your mirror's create-only writer and public reader.
   It adds missing objects before results and verifies public bytes on both new
   entries and conflicts. Leave the first release's digest paths in place.
3. In a consumer project exporting the qualified `hello` recipe, lock the
   matching catalog with `srx project lock .`. Configure `cache.toml` with
   policy `require`, the mirror read origin, your trusted publisher key and the
   signed descriptor beside its signature in a directory separate from the
   bundles. Leave the disk cache unset. Run
   `srx build .#hello --config ./cache.toml --store ./.srx/second-fresh-store`
   and check for `imported` and the expected manifest digest. Repeat with the
   first release and another fresh Store. Once both pass, distribute the second
   descriptor and signature together under their own release identity. A failed
   update leaves existing clients on the first descriptor.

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
