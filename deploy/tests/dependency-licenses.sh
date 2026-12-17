#!/bin/bash
# Export platform audit reports or inspect the serving image under its configured user.
set -eo pipefail

mode=$1
if [[ $mode == report ]]; then
    platform=$2
    out=$3
    mkdir -p "$(dirname "$out")"
    docker buildx build --platform "$platform" --target dependency-license-report \
        --output "type=local,dest=$out" --file deploy/Dockerfile .
    cat "$out/platform"
    exit
fi

if [[ $mode != check && $mode != capture ]]; then
    printf 'Unknown license check %s\n' "$mode" >&2
    exit 2
fi

image=$2
platform=$3
revision=$4
tree=$5
out=$6
identity=$(timeout -k 5 20 docker image inspect \
    --format '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}} {{.Id}}' "$image")
read -r actual actual_revision image_id <<< "$identity"
if [[ $actual != "$platform" ]]; then
    printf 'Expected %s final image, got %s\n' "$platform" "$actual" >&2
    exit 1
fi
if [[ $actual_revision != "$revision" ]]; then
    printf 'Expected image revision %s, got %s\n' "$revision" "$actual_revision" >&2
    exit 1
fi

scripts/dependency-licenses grant
python3.13 - "$image_id" "$platform" <<'PY'
import hashlib
import json
import subprocess
import sys
from pathlib import Path

image, platform = sys.argv[1:]
audit = Path("docs/DEPENDENCY-LICENSES.md").read_text()
match = [line for line in audit.splitlines() if line.startswith(f"| {platform} | ")]
assert len(match) == 1, f"{platform}: expected one audit digest row"
_, _, rows, image_hash, web_hash, _ = match[0].split("|")
lock = json.loads(Path("web/package-lock.json").read_text())["packages"]
for name in ("react", "tailwindcss", "tw-animate-css", "vite"):
    version = lock[f"node_modules/{name}"]["version"]
    assert f"| npm | {name} | {version} | browser |" in audit, f"Missing packaged contributor {name}"
excluded = "@playwright/test"
assert f"node_modules/{excluded}" in lock, "The browser-only test tool must be present in the lock"
assert f"| npm | {excluded} |" not in audit, f"Unexpected build-only contributor {excluded}"
controls = {
    "copied shadcn MIT": Path("web/src/components/ui/LICENSE-shadcn-ui.md").read_bytes().hex(),
}
for title, filename in (
    ("OpenSSL", "openssl-4.1.1/LICENSE.txt"),
    ("Feather", "feather/LICENSE"),
):
    controls[title] = (Path("deploy/licenses/notices") / filename).read_bytes().hex()
probe = """
import hashlib
import json
import os
import sys
from importlib.metadata import distribution
from pathlib import Path

image_hash, web_hash, raw_controls = sys.argv[1:]
assert os.getuid() == 10001, f"expected the normal serving UID, got {os.getuid()}"
licenses = Path("/app/licenses")
dist = Path("/app/web/dist")
assert hashlib.sha256((licenses / "LICENSE").read_bytes()).hexdigest() == (
    "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"
), "image LICENSE differs from the FSF text"
notice = (licenses / "THIRD-PARTY-NOTICES.txt").read_bytes()
for source in ("/usr/share/doc/gzip/copyright", "/usr/local/lib/python3.13/LICENSE.txt"):
    assert Path(source).read_bytes(), f"Stock notice was empty: {source}"
    print(f"Readable stock notice {source}", flush=True)
for source in (
    b"application Python and web-bundle dependencies",
    b"/usr/share/doc/<package>/copyright",
    b"/usr/local/lib/python3.13/LICENSE.txt",
    b"/usr/local/lib/python3.13/site-packages/pip-<version>.dist-info/licenses/",
    b"/usr/local/lib/python3.13/ensurepip/_bundled/",
    b"/usr/share/common-licenses/",
    b"/app/licenses/base/cpython/",
):
    assert source in notice.splitlines()[0], f"Image notice scope is missing {source!r}"
browser = (dist / "assets/THIRD-PARTY-WEB-NOTICES.txt").read_bytes()
assert b"--- node_modules/lucide-react/dist/" not in browser, "Browser notices include Lucide code files"
assert b"/assets/THIRD-PARTY-WEB-NOTICES.txt" in (dist / "index.html").read_bytes()
for name in (b"CopyrightNotice.txt", b"LICENSE.txt"):
    assert b"--- node_modules/tslib/" + name + b" ---" in browser, f"Missing tslib notice {name!r}"
controls = {key: bytes.fromhex(value) for key, value in json.loads(raw_controls).items()}
for name, text in controls.items():
    assert text and text in notice, f"Image notices missing exact {name} bytes"
    if name in ("Feather", "copied shadcn MIT"):
        assert text in browser, f"Web notices missing exact {name} bytes"
cffi = distribution("cffi")
authors = [file for file in cffi.files or () if str(file).endswith("/licenses/AUTHORS")]
assert len(authors) == 1, "Expected the audited cffi AUTHORS file"
wheel_notice = authors[0].locate().read_bytes()
assert wheel_notice and wheel_notice in notice, "Image notices are missing exact cffi AUTHORS"
assert hashlib.sha256(notice).hexdigest() == image_hash, "Image notices differ from the audit"
assert hashlib.sha256(browser).hexdigest() == web_hash, "Browser notices differ from the audit"
"""
subprocess.run(
    ["docker", "run", "--rm", "--init", "-i", "--network", "none", "--pull", "never",
     "--platform", platform, "--entrypoint", "python", image, "-",
     image_hash.strip(" `"), web_hash.strip(" `"), json.dumps(controls)],
    input=probe, text=True, check=True, timeout=40,
)
print(f"{platform}: {rows.strip()} dependency rows, notice SHA-256 {image_hash.strip(' `')}")
PY
exec python3.13 -m deploy.tests.base_image_notices "$mode" \
    --image "$image_id" --platform "$platform" --revision "$revision" --tree "$tree" --run "$out"
