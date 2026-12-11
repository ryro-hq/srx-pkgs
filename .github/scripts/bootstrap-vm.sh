#!/usr/bin/env bash
# Run on a fresh Actions runner using the environment from this workflow run.
set -euo pipefail
umask 077
root=$(pwd -P)
envdir=$root/.environment
bundle=$root/.core/target/catalog-candidate
scratch=$(mktemp -d "${RUNNER_TEMP:?}/bootstrap-tools.XXXXXXXX")
logs=$root/.evidence/bootstrap-tools
mkdir -p "$logs" "$scratch/catalog" "$scratch/sources" "$scratch/store"
git archive HEAD | tar -x -C "$scratch/catalog"
git rev-parse HEAD 'HEAD^{tree}' > "$logs/checkout.txt"
(cd "$envdir" && sha256sum -c SHA256SUMS)
jq -e '.kernel=="6.12.109" and .sdk=="0.7.3"' "$envdir/provenance.json" >/dev/null
test "$(sha256sum "$envdir/libkrunfw.so.5.6.1" | cut -d' ' -f1)" = "$(jq -er .firmware_sha256 "$envdir/provenance.json")"
jq -e --arg base "$(jq -er '.include[]|select(.host=="ubuntu-24.04")|.base_image' .github/qualification-hosts.json)" '.host=="ubuntu-24.04" and .base_image==$base' "$envdir/host-ubuntu-24.04.json" >/dev/null
for bin in srx syrox-worker; do
  pin=$(jq -er --arg n "$bin" '.binaries[$n]' "$bundle/manifest.json")
  printf '%s  %s\n' "$pin" "$bundle/$bin" | sha256sum -c -
done
cp "$envdir/provenance.json" "$envdir/host-ubuntu-24.04.json" "$bundle/manifest.json" "$logs/"
cp .syrox-core "$logs/core.txt"
bash .github/scripts/bootstrap-sources.sh "$scratch/sources" "$root" | tee "$logs/source-admission.log"
test -c /dev/kvm
sudo chown "$(id -u):$(id -g)" /dev/kvm
sudo chmod 660 /dev/kvm
export MSB_PATH=$envdir/msb MSB_LIBKRUNFW_PATH=$envdir/libkrunfw.so.5.6.1
chmod +x "$MSB_PATH"
name=bootstrap-tools
image=syrox-bootstrap:ci
create_attempted=false
# Agent and control sockets are derived from MSB_HOME and must fit sockaddr_un.
MSB_HOME=$(mktemp -d /tmp/msb.XXXXXXXX)
export MSB_HOME
cleanup() {
  local rc=$? registered
  trap - EXIT
  if [[ $create_attempted == true ]]; then
    registered=$("$MSB_PATH" ls --quiet)
    if [[ $registered == "$name" ]]; then
      "$MSB_PATH" rm --force "$name"
      echo destroyed > "$logs/cleanup.txt"
    elif [[ -z $registered && $rc -ne 0 ]]; then
      echo absent > "$logs/cleanup.txt"
    else
      echo 'VM cleanup unconfirmed' >&2
      exit 1
    fi
  fi
  rm -rf -- "$MSB_HOME"
  exit "$rc"
}
trap cleanup EXIT
"$MSB_PATH" load --input "$envdir/image.tar" --tag "$image"
create_attempted=true
"$MSB_PATH" create "$image" --pull never --name "$name" --init /usr/lib/systemd/systemd \
  --cpus 1 --max-cpus 1 --memory 2G --max-memory 2G --max-duration 95m --no-net \
  --mount-dir "$scratch/catalog:/catalog:ro,uid=1000,gid=1000" --mount-dir "$bundle:/candidate:ro,uid=1000,gid=1000" \
  --mount-dir "$scratch/sources:/sources:ro,uid=1000,gid=1000" --mount-dir "$scratch/store:/store:uid=1000,gid=1000,quota=16G" \
  --mount-dir "$logs:/evidence:uid=1000,gid=1000,quota=256M"
"$MSB_PATH" exec --timeout 90m "$name" -- /bin/bash /catalog/.github/scripts/bootstrap-guest.sh 2>&1 | tee "$logs/guest.log"
test "$(cat "$logs/result.txt")" = '3 builds + 2 Managed probes passed'
