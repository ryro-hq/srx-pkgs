#!/usr/bin/env bash
set -euo pipefail
script=$PWD/.github/scripts/catalog-draft.sh
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
mkdir bin .release .cache-release remote
export RUNNER_TEMP=$scratch GITHUB_REPOSITORY=fixture/catalog GITHUB_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa CACHE_ENABLED=true
export PATH="$scratch/bin:$PATH"
cat > bin/gh <<'PY'
#!/usr/bin/env python3
import hashlib, json, os, pathlib, sys
args = sys.argv[1:]
path = pathlib.Path("remote/state")
state = json.loads(path.read_text()) if path.exists() else None
def save():
    path.write_text(json.dumps(state))
if args[0:2] == ["release", "create"]:
    assert state is None
    state = dict(id=7, draft=True, tag_name=args[2], target_commitish=os.environ["GITHUB_SHA"], assets=[])
    save()
elif args[0:2] == ["release", "view"]:
    print(7)
elif args[0:2] == ["release", "upload"]:
    assert args[2:5] == ["catalog-"+os.environ["GITHUB_SHA"], "--repo", os.environ["GITHUB_REPOSITORY"]]
    for name in args[5:]:
        file = pathlib.Path(name)
        assert all(a["name"] != file.name for a in state["assets"])
        data = file.read_bytes()
        idx = 100 + len(state["assets"])
        pathlib.Path(f"remote/{idx}").write_bytes(data)
        state["assets"].append(dict(id=idx,name=file.name,state="uploaded",digest="sha256:"+hashlib.sha256(data).hexdigest()))
        save()
elif args[0:2] == ["api", "--paginate"]:
    print(json.dumps([[]] if "/matching-refs/" in args[-1] else [[state] if state else []]))
elif args[0] == "api" and args[-1].endswith("/releases/7"):
    print(json.dumps(state))
elif args[0] == "api" and "/assets/" in args[-1]:
    sys.stdout.buffer.write(pathlib.Path("remote", args[-1].split("/")[-1]).read_bytes())
elif args[0:2] == ["attestation", "verify"]:
    assert "--deny-self-hosted-runners" in args and args[args.index("--source-digest")+1] == os.environ["GITHUB_SHA"]
    assert pathlib.Path(args[args.index("--bundle")+1]).read_text() == "verified bundle"
    assert args[args.index("--predicate-type")+1] in ["https://slsa.dev/provenance/v1","https://spdx.dev/Document/v2.3"]
else:
    sys.exit("unexpected gh call "+str(args))
PY
chmod +x bin/gh
for file in catalog-payload.tar.gz catalog-payload.tar.gz.sha256 trusted_root.jsonl .release/{sbom.spdx.json,grype.json,SHA256SUMS} Catalog.lock Syrox.lock catalog.toml .cache-release/artifacts.{json,sig}; do
  printf '%s\n' "$file" > "$file"
done
printf 'verified bundle' > attestations.jsonl
bash "$script" prepare
bash "$script" verify
# Retry after interrupted cache upload. Attestation issuance was repeated locally.
printf 'new attestation' > attestations.jsonl
cp remote/state original.json
bash "$script" prepare
cmp original.json remote/state
# Recover a partial asset upload without replacing existing assets.
jq 'del(.assets[-1])' original.json > remote/state
bash "$script" prepare
cmp original.json remote/state
for filter in '.assets[0].digest = "changed"' '.target_commitish = "stale"' '.draft = false'; do
  jq "$filter" original.json > remote/state
  cp remote/state before.json
  if bash "$script" prepare; then echo "accepted invalid draft: $filter" >&2; exit 1; fi
  cmp before.json remote/state
done
