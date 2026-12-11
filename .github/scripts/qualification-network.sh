#!/usr/bin/env bash
set -euo pipefail

# Grant the selected source plus its locked recipe dependencies. A dependency
# with multiple reviewed versions needs an explicit selection before qualification.
jq -er --arg id "${1:?missing identity}" --slurpfile policy security/package-licenses.json '
  [.versions[] | select(.identity == $id)] |
  if length == 1 then .[0] else error("unknown or duplicate identity") end |
  . as $row |
  [$row.inputs | keys[] | select(test("^recipes/packages/[^/]+/releases\\.srx$"))
   | split("/")[2] | select(. != $row.package.name)] as $deps |
  [$row.package.source_url, ($deps[] as $dep |
    [$policy[0].packages[] | select(.name == $dep) | .url] | unique |
    if length == 1 then .[0] else error("ambiguous dependency source: " + $dep) end)] |
  "[build]", "host-toolchain = \"/usr\"", "[network]",
  (if ($row.package.name == "pcre2" or ($deps | index("pcre2")) != null)
   then "allow-https-redirect-origins = [\"https://release-assets.githubusercontent.com/\"]" else empty end),
  ("allow-https = " + (unique | @json))
' Catalog.lock
