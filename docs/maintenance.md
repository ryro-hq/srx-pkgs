# Maintain a catalog package

Use the core in `.syrox-core` for catalog locks, scaffold authoring and
qualification. `srx catalog new --help` lists the supported scaffold kinds.

## Add

1. Confirm upstream ownership, version and license. Download the exact artifact,
   verify its detached signature or a signed checksum manifest, and record the
   reviewed signer fingerprint, download URL, SHA-256 and byte limit. HTTPS and
   the digest are necessary, but do not replace publisher authentication.
2. Preview the selector, release data and typed build contract:

   ```sh
   srx catalog new demo --scaffold cmake --version 1.2.3 \
     --url https://example.org/demo-1.2.3.tar.gz --sha256 REVIEWED_SHA256 \
     --maximum-bytes 2097152 --dry-run
   ```

   Remove `--dry-run` only after inspecting the output. Source starters support
   `.tar.gz` and Linux x86-64 GNU host bootstrap. `--source-directory` can
   override the archive root. CMake defaults to Unix Makefiles, Meson uses Ninja
   without wrap downloads, and plain Make assumes `CC`, `PREFIX`, `DESTDIR`
   and an `install` target. Review actual compiler/tool dependencies, flags,
   install paths and package tests; these defaults are not managed-toolchain or
   musl support. `prebuilt` accepts a raw static Linux x86-64 ELF, uses
   `--binary-name` for its command under `usr/bin`, and checks the ELF during
   realization before it can run. Dynamic binaries and other ABI/CPU variants
   need their own reviewed recipe and qualification.
3. Define the public settings and commands, explicitly wire any platform factory,
   and add inventory and native checks before treating the recipe as releasable.
   For a raw binary, retain both the executable pin and its reviewed license
   materials; `security/package-licenses.json` can specify a separate
   `license_archive` with `url`, `sha256` and archive `root`.
4. Refresh intentionally and run the portable suite:

   ```sh
   srx catalog generate .
   srx project lock .
   srx catalog lock .
   cargo xtask check
   ```

## Update

Stable channels in `catalog.toml` use pinned upstream hosts, signing keys and
version-specific detached signatures. This automated path is only for those
onboarded channels with a supported numeric version scheme. Keep the existing
default and prior pins. Review key rotations separately: verify the new
fingerprint out of band and retain a way to verify historical releases. Never
learn or replace a trusted key from an update candidate.

To prepare an exact candidate locally, use the pinned `srx` and GnuPG:

```sh
cargo xtask updates prepare PACKAGE VERSION --output /absolute/new/output
```

The version must be newer than the latest registered version for the package.
Preparation stages changes in a disposable clone of `HEAD`; commit any local
inventory changes first if the run should use them. No checkout file, branch
or PR is changed. An unauthenticated source or an invalid catalog fails
preparation.

`ryro-bot` owns discovery and draft PR creation. The catalog preparation
workflow (`updates.yml`) only accepts a dispatch with `package`, `version`
and `expected_sha`. The dispatch ref must resolve to that exact commit; if
`main` advances, request preparation again at the new SHA. The workflow uses
read-only permissions and uploads a `prepared-updates` artifact with the patch,
signed-source evidence, `index.json` binding both files to the base SHA and
their SHA-256 digests, and `draft.md` as a human-readable preview.

The bot additionally supplies `batch_id` and `policy_revision`. The same run
then uploads `prepared-<batch_id>-<run_id>` containing a single schema 2
`prepared.json`. It binds the repository, exact base, run attempt and policy to
the staged regular files and runtime diagnostics. The bot validates those
fields, reconstructs the proposed changes without executing the patch, and
renders the validated diagnostics in the draft PR.

Schema 2 carries the entire new contents of each changed file, including
`Catalog.lock`. The raw bytes are limited to 4 MiB per file and 6 MiB total.
The serialized `prepared.json`, including Base64 content and metadata, has a
separate 8 MiB limit. Coordinate a future transport format with `ryro-bot` if
the full lock no longer fits.

Read the preparation run summary or open `draft.md` and `index.json` in the
`prepared-updates` artifact. These include the source and license review
diagnostics even for a bot-created draft. The index lists unresolved entries
in `missing_source_license_reviews` and `missing_runtime_profiles`. Its
status is `needs_source_license_review` or `needs_runtime_review` when one
review is outstanding, and `needs_source_license_and_runtime_review` when
both are outstanding.

Before native qualification, review the exact upstream source and license
materials. Record one entry per package and version in
`security/package-licenses.json`. Its `url` and `sha256` must match
`Catalog.lock`. Fill in the reviewed `license`, `purl` and `license_files`.
Review the version's runtime coverage in `security/runtime-dependencies.json`.

Run `cargo xtask qualification precheck .` from the catalog root. It fails
with a JSON diagnostic when source, license or runtime reviews are missing.
The Catalog `check` job runs the precheck through `cargo xtask check` before
it emits the VM matrix. A `prepared` entry still needs human review, native
qualification and release verification.

## Qualify

Run the checks for every registered variant/system on the pinned Debian and
Ubuntu guests; see [testing](testing.md). Capture upstream verification, native
command/service behavior and offline import. Run the package evidence command
with the canonical qualification directory and an exact selector:

```sh
cargo xtask evidence generate .release hello 2.12.1 default linux-x86_64-musl /absolute/new/evidence
cargo xtask evidence check .release hello 2.12.1 default linux-x86_64-musl /absolute/new/evidence
```

This reimports the catalog qualification bundles offline into a fresh Store,
checks the selected artifact against the current locks, and runs the same SPDX,
license and vulnerability policies as release preflight. It downloads the
pinned scanner and uses its current validated database. It records both pins
and the exact qualification report. `check` compares independently regenerated
evidence and refuses changed database or artifact identities. Regenerate on a
database change. It compares the full finding entries regardless of order.
Grype 0.121.0 omits `ignoredMatches` for an empty list. A present field must
be an array, and `matches` must always be present as an array. Ignored
findings must match the exact reviewed VEX scope. A failed scan can leave an
`INCOMPLETE` directory with diagnostics. Publish only passing evidence. These
commands are not a substitute for both VM runs or signed release attestation.
Retained source archives can be reused only after checking their reviewed
SHA-256; otherwise the source is downloaded when it is absent.

Review the exact versions in `security/runtime-dependencies.json`. The site of
the build or its target ABI does not identify linked components. The runtime
roles must match the loader/library outputs in the imported and checked bundle;
license and source policy identifies each output's reviewed component. Static
components are explicitly declared from the reviewed recipe and checked against
the qualification host inventory; they are not inferred from an ELF header.
For a prebuilt binary, review upstream static/vendored dependencies rather than
assuming a missing loader means there are no dependencies. A new or modified
recipe needs dependency review before producing release evidence. Use
`cargo xtask security dependency-scopes` to print the recipe fingerprints for
review. The evidence retains the output digests and SPDX link relationships.

## Retire

Identify consumers, describe the migration and date, and choose a replacement
default where relevant. Remove or disable the active update channel in a
reviewed PR, and remove consumer-facing recommendations before changing
selectors. Do not delete historical pins/identities to retire an entry:
`srx catalog preserve` is still required. For compromised releases follow
[recovery](security/releases.md) and notify users of the affected identities.

## Renew a security assessment

`cargo xtask security exceptions` validates expiring advisory/license exceptions
against `deny.toml`. `cargo xtask security vex-status` reports scoped VEX expiry;
`--require-current` fails on expiry. The UTC warning window is 30 days;
the expiry date itself is no longer valid.

1. Recheck the exact finding, versions, sources, patches, recipe scope and
   qualification, and document new review evidence.
   `cargo xtask security vex-scope nginx@1.30.5` prints the proposed recipe
   digest without changing policy. Use the exact product version, and
   re-assess the changed context before accepting a new digest.
2. For an unchanged scope, preview a renewal (future date within 90 days):

   ```sh
    cargo xtask security renew vex glibc@2.44 YYYY-MM-DD https://example.org/review
   ```

    Use the exact product version for other VEX assessments (for example,
    `nginx@1.30.5`). Use `advisory ADVISORY_ID` or `license 'NAME@=VERSION'` for exceptions.
   The command prints the current scope and candidate JSON, never edits policy.
   Review a diff and submit it for human approval. Drop a finding or exception
   when it no longer needs suppression; do not extend it on a timer.

## PR review checklist

- [ ] Exact sources, signer, byte limits, patches and locks are verified and
  previous version identities/default behavior are preserved or migrated.
- [ ] The typed selector and settings match the intended variant/ABI; commands,
  tools, transitive runtimes and installed outputs are explicitly reviewed.
- [ ] Both required VM runs passed for the candidate; qualification, licenses,
  SPDX and scanner output match the exact artifact and target.
- [ ] Assessments are applicable, unexpired and reviewed; no failed match is
  hidden by widening an exception. A tool-generated update is not an approval.
- [ ] The PR has human approval and all required checks, and publication will
  use the protected-branch commit, verified assets and offline import.
- [ ] Document installation, migration or retirement impact as appropriate.

## Measure authoring effort

Record the same representative package before and after on fresh checkouts.
Keep upstream pins, requirements, target/variant matrix, machine and cache
conditions comparable. Start before writing the recipe and stop when the PR
is ready for human review with qualification and complete evidence. Record:

| Run | Core/catalog revisions | Active author time | CI wait | Total elapsed | Links |
| --- | --- | ---: | ---: | ---: | --- |
| Before | baseline | — | — | — | — |
| After | candidate | — | — | — | — |

Keep plan-only timings separate. They exclude licensing, source-signature
review and native checks, and do not close the end-to-end metric.

**Local snapshot (2026-11-26):** five fresh checkouts per route, warm debug CLI,
the same synthetic CMake recipe/source pin and identical generated SRX files.
Scripted manual file creation + format with the old pin (`025f32a`) took a
median **0.385 s** through project lock/check/plan. The candidate scaffold took
**0.440 s** through the same checks, including its staged validation. This
measures machine time, not human effort or time to a qualified PR. The full
comparison remains pending.
