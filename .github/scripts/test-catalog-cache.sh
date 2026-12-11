#!/usr/bin/env bash
set -euo pipefail
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
script=.github/scripts/catalog-cache.sh
cache=$scratch/cache
mkdir -p "$cache"/{objects,results}/sha256 "$scratch/bin" "$scratch/remote"

cat > "$scratch/bin/curl" <<'PY'
#!/usr/bin/env python3
import os
import pathlib
import sys

args = sys.argv[1:]
url = args[-1]
assert args[0] == "-q"
assert "--location" not in args and "-L" not in args
assert args[args.index("--proto") + 1] == "=https"
method = "PUT" if "--upload-file" in args else "GET"
origin = "https://write.test" if method == "PUT" else "https://read.test"
assert url.startswith(origin + "/")
key = url[len(origin) + 1:]
remote = pathlib.Path(os.environ["CACHE_MOCK_REMOTE"])
with (remote / "requests").open("a") as request_log:
    print(method, key, file=request_log)
assert "CATALOG_CACHE_WRITE_TOKEN" not in os.environ
destination = remote / key
if method == "PUT":
    assert "If-None-Match: *" in args and "@-" in args
    assert sys.stdin.read() == "Authorization: Bearer fixture-token\n"
    if os.environ.get("CACHE_MOCK_MODE") == "redirect":
        print(307)
    elif destination.exists():
        print(412)
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(pathlib.Path(args[args.index("--upload-file") + 1]).read_bytes())
        print(201)
else:
    assert "@-" not in args and "Accept-Encoding: identity" in args and "--http1.1" in args
    data = destination.read_bytes()
    assert int(args[args.index("--max-filesize") + 1]) == len(data)
    out = pathlib.Path(args[args.index("--output") + 1])
    headers = pathlib.Path(args[args.index("--dump-header") + 1])
    headers.write_bytes(b"HTTP/1.1 200 OK\r\n"
                        + (b"Content-Encoding: gzip\r\n" if os.environ.get("CACHE_MOCK_MODE") == "encoded" else b"")
                        + b"\r\n")
    out.write_bytes(b"x" * len(data) if os.environ.get("CACHE_MOCK_MODE") == "corrupt" else data)
    print(200)
PY
chmod 700 "$scratch/bin/curl"
export PATH="$scratch/bin:$PATH"
export CACHE_MOCK_REMOTE="$scratch/remote"
export CATALOG_CACHE_WRITE_ORIGIN=https://write.test
export CATALOG_CACHE_READ_ORIGIN=https://read.test
export CATALOG_CACHE_WRITE_TOKEN=fixture-token

object_hash=$(printf 'object' | sha256sum)
manifest_hash=$(printf 'result' | sha256sum)
object="objects/sha256/${object_hash%% *}"
manifest="results/sha256/${manifest_hash%% *}"
printf 'object' > "$cache/$object"
printf 'result' > "$cache/$manifest"
printf 'PUT %s\nGET %s\nPUT %s\nGET %s\n' "$object" "$object" "$manifest" "$manifest" > "$scratch/expected"
bash "$script" publish "$cache"
cmp "$scratch/expected" "$CACHE_MOCK_REMOTE/requests"
: > "$CACHE_MOCK_REMOTE/requests"
bash "$script" publish "$cache"
cmp "$scratch/expected" "$CACHE_MOCK_REMOTE/requests"

# A new release shares the first object and adds an object and a manifest.
next=$scratch/next
mkdir -p "$next"/{objects,results}/sha256
cp "$cache/$object" "$next/$object"
next_object=$(printf 'second object' | sha256sum)
next_result=$(printf 'second result' | sha256sum)
next_object=objects/sha256/${next_object%% *}
next_result=results/sha256/${next_result%% *}
printf 'second object' > "$next/$next_object"
printf 'second result' > "$next/$next_result"
bash "$script" publish "$next"
cmp "$cache/$object" "$CACHE_MOCK_REMOTE/$object"
cmp "$cache/$manifest" "$CACHE_MOCK_REMOTE/$manifest"
cmp "$next/$next_object" "$CACHE_MOCK_REMOTE/$next_object"
cmp "$next/$next_result" "$CACHE_MOCK_REMOTE/$next_result"

for bad_reply in corrupt encoded; do
  : > "$CACHE_MOCK_REMOTE/requests"
  if CACHE_MOCK_MODE=$bad_reply bash "$script" publish "$cache"; then
    echo "invalid public readback ($bad_reply) must stop publication" >&2
    exit 1
  fi
  head -n 2 "$scratch/expected" | cmp - "$CACHE_MOCK_REMOTE/requests"
done
: > "$CACHE_MOCK_REMOTE/requests"
if CACHE_MOCK_MODE=redirect bash "$script" publish "$cache"; then
  echo 'a redirect must be refused' >&2
  exit 1
fi
head -n 1 "$scratch/expected" | cmp - "$CACHE_MOCK_REMOTE/requests"

: > "$CACHE_MOCK_REMOTE/requests"
printf 'tampered' > "$cache/$manifest"
if bash "$script" publish "$cache"; then
  echo 'mismatching local data must not be uploaded' >&2
  exit 1
fi
test ! -s "$CACHE_MOCK_REMOTE/requests"
