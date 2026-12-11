#!/usr/bin/env bash
# Run only on the reviewed release payload. Treat cache writes as create-only.
set -euo pipefail

fail() { printf 'catalog cache: %s\n' "$*" >&2; exit 1; }

[[ $# == 2 && -d "$2" && ! -L "$2" ]] || fail 'usage: catalog-cache.sh publish CACHE_DIRECTORY'
mode=$1
root=$2
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

case "$mode" in
  publish)
    : "${CATALOG_CACHE_WRITE_ORIGIN:?missing write origin}"
    : "${CATALOG_CACHE_READ_ORIGIN:?missing read origin}"
    : "${CATALOG_CACHE_WRITE_TOKEN:?missing create-only cache token}"
    origin_pattern='^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?$'
    for origin in "$CATALOG_CACHE_WRITE_ORIGIN" "$CATALOG_CACHE_READ_ORIGIN"; do
      [[ "$origin" =~ $origin_pattern ]] || fail 'expected a bare HTTPS origin (no path or trailing slash)'
    done
    [[ "$CATALOG_CACHE_WRITE_TOKEN" =~ ^[a-zA-Z0-9._~+/=-]+$ ]] || fail 'invalid cache bearer token'
    token=$CATALOG_CACHE_WRITE_TOKEN
    unset CATALOG_CACHE_WRITE_TOKEN
    curl_args=(--proto '=https' --noproxy '*' --globoff --silent --show-error --connect-timeout 10 --max-time 300 --write-out '%{http_code}')
    shopt -s nullglob dotglob
    entries=()
    for role in objects results; do
      [[ -d "$root/$role" && ! -L "$root/$role" &&
         -d "$root/$role/sha256" && ! -L "$root/$role/sha256" ]] || fail "missing $role layout"
      files=("$root/$role/sha256/"*)
      ((${#files[@]} > 0)) || fail "empty $role layout"
      for file in "${files[@]}"; do
        digest=${file##*/}
        [[ -f "$file" && ! -L "$file" && "$digest" =~ ^[0-9a-f]{64}$ ]] || fail "invalid $role cache entry"
        actual=$(sha256sum < "$file")
        [[ "${actual%% *}" == "$digest" ]] || fail "bytes disagree with $role/$digest"
        entries+=("$role/sha256/$digest")
      done
    done
    # Objects first. Never send credentials to the read origin, or to a redirect.
    for entry in "${entries[@]}"; do
      file=$root/$entry
      status=$(printf 'Authorization: Bearer %s\n' "$token" |
        curl -q "${curl_args[@]}" --header @- --header 'If-None-Match: *' \
          --header 'Content-Type: application/octet-stream' --upload-file "$file" \
          --output /dev/null "$CATALOG_CACHE_WRITE_ORIGIN/$entry")
      [[ "$status" == 201 || "$status" == 204 || "$status" == 412 ]] ||
        fail "unexpected PUT status $status for $entry"
      # Prove exact readable bytes even on a create-only conflict. Check the
      # public route that consumers use, not merely the writer's status code.
      size=$(wc -c < "$file")
      status=$(curl -q "${curl_args[@]}" --http1.1 --header 'Accept-Encoding: identity' \
        --max-filesize "$size" --dump-header "$scratch/headers" --output "$scratch/readback" \
        "$CATALOG_CACHE_READ_ORIGIN/$entry")
      if [[ "$status" != 200 ]] || ! cmp -s -- "$file" "$scratch/readback"; then
        fail "public readback differs or returned status $status for $entry"
      fi
      if ! awk '
        tolower($0) ~ /^content-encoding:/ {
          sub(/^[^:]+:[[:space:]]*/, ""); sub(/[[:space:]]+$/, "")
          if ($0 != "identity") exit 1
        }' "$scratch/headers"; then
        fail "read origin returned unsupported content encoding for $entry"
      fi
      printf 'verified cache entry %s\n' "$entry"
    done
    ;;
  *) fail "unknown operation: $mode" ;;
esac
