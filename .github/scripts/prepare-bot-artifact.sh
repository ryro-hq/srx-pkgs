#!/usr/bin/env bash
# Export staged regular files for the bot. The bot never executes the patch.
set -euo pipefail
checkout=$1
base=$2
package=$3
version=$4
scratch=$5

git -C "$checkout" diff --cached --name-only --no-renames -z > "$scratch/bot-paths"
: > "$scratch/bot-files.jsonl"
total=0
while IFS= read -r -d '' path; do
  case "$path" in
    catalog.toml|Catalog.lock|Syrox.lock|"recipes/packages/$package/releases.srx"|"changes/$package-$version.json") ;;
    *) printf 'Unexpected staged update file: %s\n' "$path" >&2; exit 1 ;;
  esac
  [[ "$(git -C "$checkout" ls-files -s -- "$path")" == '100644 '* ]]
  entry=$(git -C "$checkout" ls-tree "$base" -- "$path")
  before=''
  if [[ -n "$entry" ]]; then
    [[ "$entry" == '100644 blob '* ]]
    before=${entry%%$'\t'*}
    before=${before##* }
    [[ "$before" =~ ^[0-9a-f]{40}$ ]]
  fi
  git -C "$checkout" cat-file blob ":$path" > "$scratch/bot-blob"
  size=$(wc -c < "$scratch/bot-blob")
  total=$((total + size))
  [[ "$size" -le 4194304 && "$total" -le 6291456 ]]
  hash=$(sha256sum "$scratch/bot-blob" | cut -d' ' -f1)
  base64 < "$scratch/bot-blob" | tr -d '\n' > "$scratch/bot-base64"
  jq -cn --arg path "$path" --arg before "$before" --arg hash "$hash" \
    --rawfile content "$scratch/bot-base64" \
    '{path:$path,beforeBlob:($before | select(. != "") // null),sha256:$hash,content:$content}' \
    >> "$scratch/bot-files.jsonl"
done < "$scratch/bot-paths"

jq -cn --arg batch "$CATALOG_BATCH_ID" --arg base "$base" \
  --arg policy "$CATALOG_POLICY_REVISION" --argjson repository "$GITHUB_REPOSITORY_ID" \
  --argjson run "$GITHUB_RUN_ID" --argjson attempt "$GITHUB_RUN_ATTEMPT" \
  --slurpfile missing "$scratch/missing.json" --slurpfile files "$scratch/bot-files.jsonl" \
  '{schema:2,batchId:$batch,baseSha:$base,policyRevision:$policy,repositoryId:$repository,runId:$run,
    runAttempt:$attempt,missingRuntimeProfiles:$missing[0],files:$files}' > "$scratch/prepared.json"
test "$(wc -c < "$scratch/prepared.json")" -le 8388608
