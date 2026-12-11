"""Check the grants for every active catalog identity, including both Linux ABIs."""
import json
from pathlib import Path
import subprocess
import tomllib

script = ["bash", ".github/scripts/qualification-network.sh"]
rows = json.loads(Path("Catalog.lock").read_text())["versions"]
policy = json.loads(Path("security/package-licenses.json").read_text())["packages"]
for row in rows:
    package = row["package"]
    nginx_tls = package["name"] == "nginx" and package["variant"] == "default"
    pcre2 = package["name"] == "pcre2" or nginx_tls
    dependencies = {"glibc"} if package["system"].endswith("-gnu") else set()
    if nginx_tls:
        dependencies.update(("pcre2", "libressl", "zlib"))
    expected = {package["source_url"]} | {p["url"] for p in policy if p["name"] in dependencies}
    config = tomllib.loads(subprocess.check_output([*script, row["identity"]], text=True))
    network = config["network"]
    assert sorted(expected) == network["allow-https"], package
    assert network.get("allow-https-redirect-origins", []) == (
        ["https://release-assets.githubusercontent.com/"] if pcre2 else []
    ), package

invalid = subprocess.run([*script, "absent"], capture_output=True)
assert invalid.returncode and not invalid.stdout
print(f"{len(rows)} catalog network grants verified")
