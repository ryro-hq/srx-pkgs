#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $EUID == 0 ]]; then
  test "$(cat /proc/1/comm)" = systemd
  for _ in {1..300}; do test -S /run/systemd/private && break; sleep .1; done
  systemctl start user@1000.service
  for _ in {1..100}; do test -S /run/user/1000/bus && break; sleep .1; done
  test -S /run/user/1000/bus
  exec /usr/sbin/runuser -u syrox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus bash "$0"
fi
test "$(id -u)" = 1000
test "$(uname -m)" = x86_64
grep -qx 'ID=ubuntu' /etc/os-release
cd /catalog
cli=/candidate/srx
cfg=/evidence/build.toml
worker_pin=$(python3 -c 'import json; print(json.load(open("/candidate/manifest.json"))["binaries"]["syrox-worker"])')
[[ $worker_pin =~ ^[0-9a-f]{64}$ ]]
mkdir -m 700 /run/user/1000/srx-b
cat > "$cfg" <<EOF
[build]
host-toolchain = "/usr"

[build.managed]
worker = "/candidate/syrox-worker"
worker-sha256 = "$worker_pin"
scope = "user"
user-bus = "/run/user/1000/bus"
socket-parent = "/run/user/1000/srx-b"
EOF
declare -A artifacts actions receipts
names=(bootstrap_e2fsprogs_1_47_4_gnu bootstrap_binutils_2_47_gnu bootstrap_make_4_4_1_gnu
       source_built_binutils_probe source_built_make_binutils_probe)
sources=(e2fsprogs-1.47.4.tar.xz binutils-2.47.tar.xz make-4.4.1.tar.gz)
for i in 0 1 2; do
  "$cli" project import-source . "${names[i]}" 0 --file "/sources/${sources[i]}" --store /store --root "source_${names[i]}"
done
for name in "${names[@]}"; do
  out=/evidence/$name
  "$cli" build ".#$name" -v --offline --config "$cfg" --store /store 2>&1 | tee "$out.log"
  grep -q '^built ' "$out.log"
  artifact=$(awk '$1=="artifact" {print $2}' "$out.log")
  [[ $artifact =~ ^[0-9a-f]{64}$ ]]
  artifacts[$name]=$artifact
  for k in action receipt; do
    pin=$(awk -v k="$k" '$1==k {print $2}' "$out.log")
    [[ $pin =~ ^[0-9a-f]{64}$ ]]
    object=/store/objects/sha256/${pin:0:2}/$pin
    printf '%s  %s\n' "$pin" "$object" | sha256sum -c -
    cp "$object" "$out.$k"
    if [[ $k == action ]]; then actions[$name]=$pin; else receipts[$name]=$pin; fi
  done
  grep -Fxq 'payload-settlement subreaper-echild' "$out.receipt"
  grep -Fxq 'settlement systemd-unit-inactive-or-collected' "$out.receipt"
  if [[ $name == source_built* ]]; then
    grep -Fxq 'toolchain none' "$out.receipt"
    producers=(bootstrap_binutils_2_47_gnu)
    if [[ $name == source_built_make* ]]; then producers+=(bootstrap_make_4_4_1_gnu); fi
    grep -Fxq "selected-inputs ${#producers[@]}" "$out.action"
    for p in "${producers[@]}"; do
      grep -Fxq "selected-input built ${receipts[$p]} ${actions[$p]} ${artifacts[$p]} out" "$out.action"
    done
  else
    grep -Eq '^toolchain [0-9a-f]{64}$' "$out.receipt"
  fi
done
printf '%s\n' '3 builds + 2 Managed probes passed' > /evidence/result.txt
