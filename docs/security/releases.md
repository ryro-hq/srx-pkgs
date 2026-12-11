# Releases and recovery

Core releases use a verified SemVer tag pointing to a commit on main. Catalog
releases use `catalog-<full-commit-sha>` after both pinned userspaces qualify every
matrix entry. Documentation-only changes do not publish catalog releases. Older
published snapshots and source pins are retained without rewriting history.

The catalog pin containing [core PR #62](https://github.com/ryro-hq/srx/pull/62)
includes the [pre-release format reset](https://github.com/ryro-hq/srx/blob/1d111b881734965fd59e80c23e969e15e35bb91c/docs/migrations/format-reset.md).
Previous package versions, source pins and historical identity records are
retained, but the newly qualified artifacts have different derived identities.
Keep using the original core for older immutable snapshots and bundles. To
upgrade, wait for a verified release built with the new core, pin that catalog
snapshot and regenerate consumer locks with `srx project lock`.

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

The publisher exports `attestations.jsonl` and a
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

## Publication preflight

The [failed #6 job](https://github.com/ryro-hq/srx-pkgs/actions/runs/39555337165/job/119087618722)
received HTTP 403 before creating a release: the workflow token cannot read
repository administration settings. Keep immutable releases enabled and
the protected `catalog-publication` environment restricted to `main`. The
publisher no longer reads repository settings or needs an administrative
credential. It uses only the job token for releases and attestations.

Before publishing, the job verifies the complete payload inventory, both
attestations and each uploaded draft asset's digest against the local bytes.
Missing or mismatching assets leave a draft. After publishing, the job checks
that the actual release is immutable, no longer a draft, and that its tag
resolves to the expected commit. This check detects unsafe repository
configuration after publication; do not distribute a release that fails it.
Inspect any remaining draft before retrying. Retain the run and verify offline
import with the pinned core; local tests do not prove live publication.

## Update proposals

The catalog has no schedule or App credentials for update proposals. `ryro-bot`
owns discovery, dispatch and opening draft PRs; the catalog runs only the
[read-only preparation](../maintenance.md#update) and returns evidence and
review notes. Before enabling the bot integration, verify a signed candidate
and a draft with the required checks. Keep human approval, stale-review
dismissal, catalog qualification and DCO on `main`; the bot does not approve,
merge or publish.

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
