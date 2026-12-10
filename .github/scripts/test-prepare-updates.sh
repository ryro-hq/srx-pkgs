#!/usr/bin/env bash
set -euo pipefail

xtask=$1
script="$PWD/.github/scripts/prepare-updates.sh"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/catalog"
cd "$scratch/catalog"
git init --quiet
mkdir -p recipes/packages/nginx security
recipe=recipes/packages/nginx/build.srx
echo 'fixture recipe' > "$recipe"
echo 'fixture release' > recipes/packages/nginx/releases.srx
cat > catalog.toml <<'TOML'
schema = 2
[defaults]
nginx = "1.0"
[[releases]]
name = "nginx"
version = "1.0"
combinations = [{variant = "minimal", system = "linux-x86_64-gnu"}, {variant = "minimal", system = "linux-x86_64-musl"}]
TOML
echo 'fixture project lock' > Syrox.lock
pin=$(sha256sum "$recipe" | cut -d' ' -f1)
scope=$(printf 'srx-catalog-runtime-dependencies-v1\n%s\0%s\n' "$recipe" "$pin" | sha256sum | cut -d' ' -f1)
jq -n --arg recipe "$recipe" --arg pin "$pin" '
  {versions:[("linux-x86_64-gnu","linux-x86_64-musl") |
    {package:{name:"nginx",version:"1.0",variant:"minimal",system:.,source:"upstream"},inputs:{($recipe):$pin}}]}
' > Catalog.lock
jq -n --arg scope "$scope" '
  {schema:1,profiles:[("linux-x86_64-gnu","linux-x86_64-musl") |
    {name:"nginx",versions:["1.0","1.2"],variant:"minimal",system:.,recipe_sha256:$scope}]}
' > security/runtime-dependencies.json
git add .
git -c user.name=Fixture -c user.email=fixture@example.invalid -c core.hooksPath=/dev/null \
  commit --quiet -m fixture
base=$(git rev-parse HEAD)

cat > "$scratch/srx" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
test "$1" = catalog
case "$2" in
  generate|check|lock) exit 0 ;;
  add) ;;
  *) exit 1 ;;
esac
cd "$3"
if [[ "$4" != nginx || "$5" == 1.3 ]]; then exit 1; fi
mkdir -p changes
jq --arg version "$5" '.versions += [.versions[] | .package.version = $version]' \
  Catalog.lock > new-lock
mv new-lock Catalog.lock
cat >> catalog.toml <<TOML
[[releases]]
name = "nginx"
version = "$5"
combinations = [{variant = "minimal", system = "linux-x86_64-gnu"}, {variant = "minimal", system = "linux-x86_64-musl"}]
TOML
printf '%s\n' "$5" >> Syrox.lock
printf '%s\n' "$5" >> recipes/packages/nginx/releases.srx
jq -n --arg version "$5" '{
  name:"nginx",version:$version,signing_authority:{signing_key:("A"*40)},
  combinations:[("linux-x86_64-gnu","linux-x86_64-musl") |
    {package:{name:"nginx",version:$version,variant:"minimal",system:.,source_sha256:("a"*64),
    source_url:"https://example.invalid/archive",signature_url:"https://example.invalid/signature"}}]
}' > "changes/nginx-$5.json"
EOF
chmod 755 "$scratch/srx"
export SRX="$scratch/srx" CATALOG_UPDATE_CONTAINER=false

bash "$script" "$xtask" nginx 1.1 "$scratch/missing"
patch_sha=$(sha256sum "$scratch/missing/nginx-1.1.patch" | cut -d' ' -f1)
evidence_sha=$(sha256sum "$scratch/missing/nginx-1.1.json" | cut -d' ' -f1)
jq -e --arg base "$base" --arg patch "$patch_sha" --arg evidence "$evidence_sha" '
  .[0] | .base_sha == $base and .sha256 == $patch and .evidence_sha256 == $evidence
    and .status == "needs_runtime_review" and (.missing_runtime_profiles | length == 2)
    and ([.missing_runtime_profiles[].target] == ["linux-x86_64-gnu","linux-x86_64-musl"])
' "$scratch/missing/index.json" >/dev/null
for target in linux-x86_64-gnu linux-x86_64-musl; do
  grep -Fq "\`nginx\` / \`1.1\` / \`minimal\` / \`$target\`" "$scratch/missing/draft.md"
done
git apply --check "$scratch/missing/nginx-1.1.patch"
test ! -e "$scratch/missing/prepared.json"

export CATALOG_BATCH_ID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export CATALOG_POLICY_REVISION=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
export GITHUB_SHA="$base" GITHUB_REPOSITORY_ID=9 GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=2
bash "$script" "$xtask" nginx 1.1 "$scratch/bot"
before=$(git rev-parse "$base:catalog.toml")
jq -e --arg base "$base" --arg before "$before" --arg batch "$CATALOG_BATCH_ID" \
  --arg policy "$CATALOG_POLICY_REVISION" --arg hash "$evidence_sha" '
  .schema == 2 and .baseSha == $base and .batchId == $batch and .policyRevision == $policy
  and .repositoryId == 9 and .runId == 42 and .runAttempt == 2
  and (.missingRuntimeProfiles | length == 2)
  and any(.files[]; .path == "catalog.toml" and .beforeBlob == $before)
  and (.missingRuntimeProfiles as $missing |
    any(.files[]; .path == "changes/nginx-1.1.json" and .beforeBlob == null and .sha256 == $hash
      and ((.content | @base64d | fromjson | .combinations |
        map(.package | {package:.name,version,variant,target:.system}) | sort) ==
        ($missing | sort))))
' "$scratch/bot/prepared.json" >/dev/null
if GITHUB_SHA="$CATALOG_POLICY_REVISION" bash "$script" "$xtask" nginx 1.1 "$scratch/wrong-base"; then
  echo 'Unexpectedly prepared an update for a different base.' >&2
  exit 1
fi
test ! -e "$scratch/wrong-base"
unset CATALOG_BATCH_ID CATALOG_POLICY_REVISION

bash "$script" "$xtask" nginx 1.2 "$scratch/reviewed"
jq -e '.[0] | .status == "prepared" and .missing_runtime_profiles == []' \
  "$scratch/reviewed/index.json" >/dev/null
if bash "$script" "$xtask" nginx 1.3 "$scratch/rejected"; then
  echo 'Unexpectedly prepared an unauthenticated candidate.' >&2
  exit 1
fi
test ! -e "$scratch/rejected"
test -z "$(git status --porcelain)"
test "$(git rev-parse HEAD)" = "$base"
echo 'update preparation: reviewed, missing profiles, and rejected source cases passed'
