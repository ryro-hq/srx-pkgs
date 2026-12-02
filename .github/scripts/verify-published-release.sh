#!/usr/bin/env bash
set -euo pipefail

tag=${1:?expected release tag}
target=${2:?expected commit SHA}
repo=${GITHUB_REPOSITORY:?expected repository}
release=$(gh api "repos/$repo/releases/tags/$tag")
if ! jq -e --arg tag "$tag" '.tag_name == $tag and .immutable == true and .draft == false' \
  <<< "$release" >/dev/null; then
  echo "Release $tag is not a published immutable release." >&2
  exit 1
fi
actual=$(gh api "repos/$repo/commits/tags/$tag" --jq .sha)
if [[ "$actual" != "$target" ]]; then
  echo "Release tag $tag does not resolve to the expected commit." >&2
  exit 1
fi
