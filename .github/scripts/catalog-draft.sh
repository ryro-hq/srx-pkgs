#!/usr/bin/env bash
# Called by the environment-protected publication job, once before cache upload
# and once immediately before promotion. Never replace a draft asset.
set -euo pipefail
mode=${1:?expected prepare or verify}
repo=${GITHUB_REPOSITORY:?}
sha=${GITHUB_SHA:?}
[[ "$sha" =~ ^[a-f0-9]{40}$ ]]
tag=catalog-$sha
api=repos/$repo/releases
state=${RUNNER_TEMP:?}/catalog-draft.json
idfile=$RUNNER_TEMP/catalog-draft.id
assets=(catalog-payload.tar.gz catalog-payload.tar.gz.sha256 attestations.jsonl trusted_root.jsonl
        .release/sbom.spdx.json .release/grype.json .release/SHA256SUMS Catalog.lock Syrox.lock catalog.toml)
if [[ "${CACHE_ENABLED:-}" == true ]]; then
  assets+=(.cache-release/artifacts.json .cache-release/artifacts.sig)
fi

refresh() {
  gh api "$api/$draft" > "$state"
  jq -e --arg tag "$tag" --arg sha "$sha" --argjson id "$draft" '
    .id == $id and .draft == true and .target_commitish == $sha and .tag_name == $tag
  ' "$state" >/dev/null
}
verify_assets() {
  refresh
  jq -e --argjson count "${#assets[@]}" '(.assets | length) == $count' "$state" >/dev/null
  for asset in "${assets[@]}"; do
    hash=$(sha256sum < "$asset")
    jq -e --arg name "${asset##*/}" --arg hash "sha256:${hash%% *}" '
      [.assets[] | select(.name == $name and .state == "uploaded" and .digest == $hash)] | length == 1
    ' "$state" >/dev/null || { echo "draft asset mismatch: $asset" >&2; return 1; }
  done
}

if [[ "$mode" == verify ]]; then
  read -r draft < "$idfile"
  [[ "$draft" =~ ^[1-9][0-9]*$ ]]
  verify_assets
  exit
fi
[[ "$mode" == prepare ]]
# A lookup failure is distinct from an empty result. Published releases,
# pre-existing tags and drafts for a different commit cannot be resumed.
gh api --paginate --slurp "repos/$repo/git/matching-refs/tags/$tag" |
  jq -e --arg ref "refs/tags/$tag" '[.[][] | select(.ref == $ref)] | length == 0' >/dev/null
draft=$(gh api --paginate --slurp "$api?per_page=100" | jq -er --arg tag "$tag" --arg sha "$sha" '
  [ .[][] | select(.tag_name == $tag) ] |
  if length == 0 then "new"
  elif length == 1 and .[0].draft == true and .[0].target_commitish == $sha then .[0].id
  else error("tag does not identify a unique matching draft") end')
if [[ "$draft" == new ]]; then
  gh release create "$tag" --repo "$repo" --target "$sha" --draft --title "$tag" \
    --notes 'Native GNU/musl qualification in pinned Debian and Ubuntu userspaces. See the release payload for exact inputs, manifests and qualification evidence.'
  draft=$(gh release view "$tag" --repo "$repo" --json databaseId --jq .databaseId)
fi
[[ "$draft" =~ ^[1-9][0-9]*$ ]]
refresh

# Attestations may be issued again on rerun. Reuse the original bundle only
# after authenticating it for this payload against freshly obtained trust roots.
attestation_id=$(jq -er '[.assets[] | select(.name == "attestations.jsonl")] |
  if length == 0 then "new" elif length == 1 and .[0].state == "uploaded" then .[0].id
  else error("incomplete attestation asset") end' "$state")
if [[ "$attestation_id" != new ]]; then
  [[ "$attestation_id" =~ ^[1-9][0-9]*$ ]]
  gh api -H 'Accept: application/octet-stream' "$api/assets/$attestation_id" > attestations.jsonl
fi
for predicate in https://slsa.dev/provenance/v1 https://spdx.dev/Document/v2.3; do
  gh attestation verify catalog-payload.tar.gz --repo "$repo" --bundle attestations.jsonl \
    --custom-trusted-root trusted_root.jsonl --signer-workflow "$repo/.github/workflows/catalog.yml" \
    --source-digest "$sha" --predicate-type "$predicate" --deny-self-hosted-runners
done

missing=()
for asset in "${assets[@]}"; do
  hash=$(sha256sum < "$asset")
  decision=$(jq -er --arg name "${asset##*/}" --arg hash "sha256:${hash%% *}" '
    [.assets[] | select(.name == $name)] |
    if length == 0 then "upload"
    elif length == 1 and .[0].state == "uploaded" and .[0].digest == $hash then "keep"
    else error("draft asset mismatch: " + $name) end' "$state")
  if [[ "$decision" == upload ]]; then missing+=("$asset"); fi
done
jq -e --argjson expected "${#assets[@]}" --argjson absent "${#missing[@]}" \
  '(.assets | length) + $absent == $expected' "$state" >/dev/null
if (( ${#missing[@]} )); then gh release upload "$tag" --repo "$repo" "${missing[@]}"; fi
verify_assets
printf '%s\n' "$draft" > "$idfile"
