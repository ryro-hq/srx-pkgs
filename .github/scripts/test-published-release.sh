#!/usr/bin/env bash
set -euo pipefail

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cat > "$scratch/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
test "$GH_TOKEN" = mock-job-token
case "$*" in
  "api repos/owner/catalog/releases/tags/$TAG")
    case "$RESPONSE" in
      api-error) echo 'HTTP 403' >&2; exit 1 ;;
      mutable) printf '{"tag_name":"%s","draft":false,"immutable":false}\n' "$TAG" ;;
      draft) printf '{"tag_name":"%s","draft":true,"immutable":true}\n' "$TAG" ;;
      malformed) echo '{"unexpected":true}' ;;
      wrong-tag) echo '{"tag_name":"other","draft":false,"immutable":true}' ;;
      *) printf '{"tag_name":"%s","draft":false,"immutable":true}\n' "$TAG" ;;
    esac ;;
  "api repos/owner/catalog/commits/tags/$TAG --jq .sha")
    if [[ "$RESPONSE" == wrong-commit ]]; then
      echo bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    else
      echo "$TARGET"
    fi ;;
  *) echo "Unexpected API call: $*" >&2; exit 1 ;;
esac
EOF
chmod 755 "$scratch/gh"
export PATH="$scratch:$PATH" GITHUB_REPOSITORY=owner/catalog GH_TOKEN=mock-job-token
export TARGET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export TAG="catalog-$TARGET"
check=.github/scripts/verify-published-release.sh
for response in api-error mutable draft malformed wrong-tag wrong-commit; do
  if RESPONSE="$response" bash "$check" "$TAG" "$TARGET" >"$scratch/log" 2>&1; then
    echo "Unexpectedly accepted $response" >&2
    exit 1
  fi
done
RESPONSE=published bash "$check" "$TAG" "$TARGET"
echo 'published release: checks passed using only the job token'
