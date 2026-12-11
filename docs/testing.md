# Testing the catalog

With the pinned `srx` on PATH (or `SRX=/absolute/path`), run `cargo xtask check` in
a fresh checkout. Rust is pinned by `rust-toolchain.toml`; no root privileges or
Python interpreter are needed for these maintenance checks. Locks are read-only.

| Command | Scope |
| --- | --- |
| `cargo xtask check` | Formatting, generated data, project/catalog locks and all portable suites |
| `cargo xtask fmt` | Explicit Rust and maintained srx formatting |
| `cargo xtask test --suite projections` | Exact package/platform selection, unsupported targets, nominal configured builders, shared libc and seed refinements |
| `cargo xtask test --suite authoring` | Dry run, escaping, collisions, concurrent authors and generated-project planning |
| `cargo xtask test --suite scaffolds` | CMake, Meson, Make and static prebuilt scaffold generation and typed planning |
| `cargo xtask test --suite examples` | Four K3s examples, TOML host input and comment-preserving YAML patches |
| `cargo xtask test --suite all` | All suites and Rust qualification/security unit tests |
| `cargo xtask security audit` | cargo-deny, including maintenance dependencies |
| `cargo xtask security workflows` | SHA pinning policy, actionlint and its ShellCheck integration |

Tests create and lock only isolated temporary fixture projects. They never acquire
packages or activate services. Source replacement, syntax/type errors and mismatched
nominal settings must fail before realization. VM execution is a separate required
CI lane for relevant changes and weekly qualification.

`.github/qualification-hosts.json` pins both userspaces. `cargo xtask qualification
matrix MATRIX.json` expands each identity across hosts without allowing metadata
overrides. `record HOST DIRECTORY` binds image/runtime/firmware hashes; `verify
HOST DIRECTORY` binds every successful report and confirmed cleanup to the manifest.
Each native qualification job builds in a fresh private Store. Do not restore
or save a full Store as a CI cache: cross-run materialized views can be rejected
by the guest's integrity checks. The separately pinned environment cache and
the qualification reports and bundles are still retained.

The canonical guest is pinned to Debian Forky and qualifies against the
Debian-signed `musl-dev` 1.2.6-2. Ubuntu 24.04 remains the independent second
userspace, not the source of published bundles. The bound guest `os-release`
and unmodified host SPDX are retained for both guests.

Only root prose documents and `docs/*.md` are eligible for the conservative doc-only
classification. Unknown paths, recipes, contracts, locks, dependency/tool/workflow
changes run full qualification. `verify` also requires Cargo policy, workflow checks and retained-identity checks. The `success`
context is transitional until required GitHub rules use `verify`.
