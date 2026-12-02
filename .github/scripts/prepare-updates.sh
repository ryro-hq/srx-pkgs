#!/usr/bin/env bash
# Invoked by cargo xtask; candidate edits stay in a disposable clone.
set -euo pipefail
export LC_ALL=C

xtask=$1
name=$2
version=$3
output=$4
if ! [[ "$name" =~ ^[a-z][a-z0-9_]{0,63}$ && ${#version} -le 64 &&
        "$version" =~ ^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){1,3}$ ]]; then
  echo 'Expected an exact package name and numeric upstream version.' >&2
  exit 1
fi
root=$(git rev-parse --show-toplevel)
base=$(git -C "$root" rev-parse HEAD)
bot=false
if [[ -n "${CATALOG_BATCH_ID:-}" || -n "${CATALOG_POLICY_REVISION:-}" ]]; then
  if ! [[ "${CATALOG_BATCH_ID:-}" =~ ^[0-9a-f]{64}$ &&
          "${CATALOG_POLICY_REVISION:-}" =~ ^[0-9a-f]{40}$ &&
          "${GITHUB_REPOSITORY_ID:-}" =~ ^[1-9][0-9]{0,14}$ &&
          "${GITHUB_RUN_ID:-}" =~ ^[1-9][0-9]{0,14}$ &&
          "${GITHUB_RUN_ATTEMPT:-}" =~ ^[1-9][0-9]{0,14}$ &&
          "${GITHUB_SHA:-}" == "$base" ]]; then
    echo 'Invalid ryro-bot preparation context.' >&2
    exit 1
  fi
  bot=true
fi
scratch=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/catalog-update.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
checkout="$scratch/candidate"
srx=${SRX:-srx}

maintenance() {
  if [[ "${CATALOG_UPDATE_CONTAINER:-}" == true ]]; then
    local readonly=true
    if [[ "$1" == add ]]; then readonly=false; fi
    docker run --rm --user "$(id -u):$(id -g)" --dns-option single-request \
      --mount "type=bind,src=$checkout,dst=/catalog,readonly=$readonly" \
      --mount "type=bind,src=$root/.core/target/catalog-candidate/srx,dst=/usr/local/bin/srx,readonly" \
      syrox-maintenance:ci /usr/local/bin/srx catalog "$1" /catalog "${@:2}"
  else
    "$srx" catalog "$1" "$checkout" "${@:2}"
  fi
}

git clone --quiet --shared --no-checkout "$root" "$checkout"
git -C "$checkout" -c core.hooksPath=/dev/null checkout --quiet --detach "$base"
existing=$(jq -r --arg name "$name" '.versions[].package | select(.name == $name) | .version' "$checkout/Catalog.lock" | sort -V | tail -n 1)
if [[ -z "$existing" || "$existing" == "$version" || "$(printf '%s\n' "$existing" "$version" | sort -V | tail -n 1)" != "$version" ]]; then
  echo "Refusing $name $version: not newer than the latest registered exact version." >&2
  exit 1
fi
maintenance add "$name" "$version"
maintenance generate --check
maintenance check
maintenance lock --check
"$xtask" updates missing-runtime-profiles "$checkout" > "$scratch/missing.json"

change="changes/$name-$version.json"
# Verify the recorded signed-source pins before exporting the proposal.
jq -e --arg name "$name" --arg version "$version" \
  '.name == $name and .version == $version and
  (.signing_authority.signing_key | type == "string" and test("^[A-F0-9]{40}$")) and
  (.combinations | length > 0 and all(.[].package;
    .name == $name and .version == $version and
    (.source_sha256 | type == "string" and test("^[a-f0-9]{64}$")) and
    (.source_url | type == "string" and startswith("https://")) and
    (.signature_url | type == "string" and startswith("https://"))))' \
  "$checkout/$change" >/dev/null
git -C "$checkout" add -- catalog.toml Catalog.lock Syrox.lock "recipes/packages/$name/releases.srx" "$change"
git -C "$checkout" diff --cached --no-ext-diff --binary --full-index > "$scratch/update.patch"
test -s "$scratch/update.patch"
if "$bot"; then
  bash "$(dirname -- "${BASH_SOURCE[0]}")/prepare-bot-artifact.sh" \
    "$checkout" "$base" "$name" "$version" "$scratch"
fi

patch="$name-$version.patch"
evidence="$name-$version.json"
patch_pin=$(sha256sum "$scratch/update.patch" | cut -d' ' -f1)
evidence_pin=$(sha256sum "$checkout/$change" | cut -d' ' -f1)
{
  printf "Prepares \`%s %s\` from its pinned upstream signing authority. Defaults remain unchanged.\n\n" "$name" "$version"
  printf "Base commit: \`%s\`. Signed source, generated catalog and exact locks checked.\n\n" "$base"
  if jq -e 'length > 0' "$scratch/missing.json" >/dev/null; then
    printf '### Runtime dependency review required before qualification\n\n'
    printf "Review and update \`security/runtime-dependencies.json\` for:\n\n"
    jq -r '.[] | "- `\(.package)` / `\(.version)` / `\(.variant)` / `\(.target)`"' "$scratch/missing.json"
    printf '\n'
  fi
  printf 'Human review, native qualification and the release gates are still required.\n'
} > "$scratch/draft.md"
jq -n --arg name "$name" --arg version "$version" --arg base "$base" \
  --arg patch "$patch" --arg patch_pin "$patch_pin" --arg evidence "$evidence" --arg evidence_pin "$evidence_pin" \
  --slurpfile missing "$scratch/missing.json" \
  '[{name:$name,version:$version,base_sha:$base,patch:$patch,sha256:$patch_pin,
    evidence:$evidence,evidence_sha256:$evidence_pin,draft_body:"draft.md",
    status:(if ($missing[0] | length) > 0 then "needs_runtime_review" else "prepared" end),
    missing_runtime_profiles:$missing[0]}]' > "$scratch/index.json"

mkdir -- "$output"
cp -- "$checkout/$change" "$output/$evidence"
cp -- "$scratch/update.patch" "$output/$patch"
cp -- "$scratch/draft.md" "$scratch/index.json" "$output/"
if "$bot"; then
  cp -- "$scratch/prepared.json" "$output/"
fi
