#!/bin/bash
# The promotion case: replay the workflow's own promotion step against a credential-free local registry.
# The staged image's native manifest is pushed by digest, then the step copies it to the version tag
# and latest and reads each tag back. A control runs the same step without --prefer-index=false and must fail
# the digest equality check. The registry listens on an ephemeral loopback port and is removed on exit.
set -euo pipefail
umask 077

image=$1
run=$2
project=$3
python=$4
artifact="$run/image-promotion"
mkdir "$artifact"
archive="${5:-$run}/image-promotion-stage.tar"
registry_image=registry:3@sha256:478f5cb50b0be69cec368703677c25cfc92f69b47dc35ad0d79f797f461f00d2
name="$project-registry"
cleanup() {
    local status=$?
    trap - EXIT
    rm -f -- "$archive" || status=1
    if docker container inspect "$name" > /dev/null 2>&1; then
        docker rm --force --volumes "$name" > /dev/null || status=1
    fi
    if [[ -n "$(docker container ls --all --quiet --filter "label=portsnplugs.test=$project-registry")" ]]; then
        printf 'promotion: registry container %s was not removed\n' "$name" >&2
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'exit 124' ALRM

fail() {
    printf 'promotion: %s\n' "$1" >&2
    exit 1
}
digest_of() {
    docker buildx imagetools inspect --raw "$1" |
        python3 -c 'import hashlib, sys; print("sha256:" + hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'
}

docker run --detach --name "$name" --label "portsnplugs.test=$project-registry" --publish 127.0.0.1::5000 \
    --pull missing "$registry_image" > /dev/null
port=$(docker port "$name" 5000/tcp | sed -n 's/^127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' | head -n 1)
[[ -n "$port" ]] || fail 'registry has no loopback port'
repository="127.0.0.1:$port/portsnplugs"
# One poller waits for the registry API, bounded by the sequence step.
python3 - "http://127.0.0.1:$port/v2/" <<'PY'
import sys
import time
import urllib.request

while True:
    try:
        urllib.request.urlopen(sys.argv[1], timeout=2).close()
        break
    except OSError:
        time.sleep(0.2)
PY

# Stage: the staged image's single native-platform manifest, pushed and resolved by digest. The client uploads
# the saved image's blobs and manifest bytes itself: Docker Desktop's daemon cannot reach the host loopback.
platform="linux/$(docker image inspect --format '{{.Architecture}}' "$image")"
docker image save --platform "$platform" --output "$archive" "$image"
python3 - "$archive" "http://127.0.0.1:$port/v2/portsnplugs" "$platform" > "$artifact/push.log" <<'PY'
import hashlib
import json
import sys
import tarfile
import urllib.parse
import urllib.request

archive, base, platform = sys.argv[1:]
INDEXES = {"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}
with tarfile.open(archive) as tar:
    def blob(digest):
        return tar.extractfile(f"blobs/{digest.replace(':', '/')}").read()

    def manifests(descriptor):
        if descriptor["mediaType"] not in INDEXES:
            return [descriptor]
        children = json.loads(blob(descriptor["digest"]))["manifests"]
        return [found for child in children
                if f"{child.get('platform', {}).get('os')}/{child.get('platform', {}).get('architecture')}" == platform
                for found in manifests(child)]

    found = [found for top in json.loads(tar.extractfile("index.json").read())["manifests"] for found in manifests(top)]
    assert len({entry["digest"] for entry in found}) == 1, found
    descriptor = found[0]
    raw = blob(descriptor["digest"])
    manifest = json.loads(raw)
    for entry in (manifest["config"], *manifest["layers"]):
        data = blob(entry["digest"])
        assert "sha256:" + hashlib.sha256(data).hexdigest() == entry["digest"], entry
        start = urllib.request.urlopen(urllib.request.Request(f"{base}/blobs/uploads/", method="POST"), timeout=30)
        location = urllib.parse.urljoin(base, start.headers["Location"])
        separator = "&" if "?" in location else "?"
        urllib.request.urlopen(urllib.request.Request(
            f"{location}{separator}digest={entry['digest']}", data=data, method="PUT",
            headers={"Content-Type": "application/octet-stream"}), timeout=120).close()
    urllib.request.urlopen(urllib.request.Request(
        f"{base}/manifests/staged", data=raw, method="PUT",
        headers={"Content-Type": descriptor["mediaType"]}), timeout=30).close()
print(f"pushed {descriptor['digest']} ({descriptor['mediaType']}) with {len(manifest['layers'])} layers")
PY
rm -- "$archive"
staged=$(digest_of "$repository:staged")
docker buildx imagetools inspect --raw "$repository@$staged" > "$artifact/staged-manifest.json"
media_type=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["mediaType"])' "$artifact/staged-manifest.json")
case "$media_type" in
    application/vnd.oci.image.manifest.v1+json|application/vnd.docker.distribution.manifest.v2+json) ;;
    *) fail "staged $staged is $media_type, not a single manifest" ;;
esac
# The configuration shape the workflow's manifest check reads.
docker buildx imagetools inspect --format '{{json .Image}}' "$repository@$staged" > "$artifact/staged-config.json"
python3 - "$artifact/staged-config.json" "$(git rev-parse HEAD)" "$platform" <<'PY'
import json
import sys

image = json.load(open(sys.argv[1]))
labels = image["config"]["Labels"]
assert f"{image['os']}/{image['architecture']}" == sys.argv[3], image
assert labels["org.opencontainers.image.revision"] == sys.argv[2], labels
print(f"staged configuration: {sys.argv[3]}, revision label {sys.argv[2]}")
PY
printf 'staged %s@%s (%s)\n' "$repository" "$staged" "$media_type"

# Extract the workflow's promotion step and run it with a Git shim that answers only the upstream lookup.
"$python" - .github/workflows/release-image.yml "$artifact/promote.sh" <<'PY'
import sys
from pathlib import Path

import yaml

workflow = yaml.load(Path(sys.argv[1]).read_text(), Loader=yaml.BaseLoader)
step, = [step for step in workflow["jobs"]["publish"]["steps"] if step.get("name") == "Promote the verified digest"]
Path(sys.argv[2]).write_text(step["run"])
PY
revision=$(git rev-parse HEAD)
version=v10.20.30
mkdir "$artifact/bin"
cat > "$artifact/bin/git" <<EOF
#!/bin/bash
if [[ \$# == 7 && \$1 == ls-remote && \$2 == --exit-code && \$3 == --refs && \$4 == --tags &&
      \$5 == --sort=-version:refname && \$6 == https://github.com/simonliu99/portsnplugs.git && \$7 == 'v*' ]]; then
    printf '%s\trefs/tags/%s\n' '$revision' '$version' '$revision' 'v10.9.99'
else
    printf 'Unexpected upstream Git lookup\n' >&2
    exit 1
fi
EOF
chmod 0700 "$artifact/bin/git"
promote() {
    env PATH="$artifact/bin:$PATH" REGISTRY_IMAGE="$repository" DIGEST="$staged" GITHUB_REF="refs/tags/$version" \
        bash --noprofile --norc -eo pipefail "$1"
}
promote "$artifact/promote.sh" > "$artifact/promote.log" 2>&1 || { cat "$artifact/promote.log" >&2; fail 'promotion step failed'; }
for tag in "$version" latest; do
    [[ "$(digest_of "$repository:$tag")" == "$staged" ]] || fail "$tag does not resolve to $staged"
    grep -Fxq "Promoted $repository:$tag at $staged" "$artifact/promote.log" || fail "no promotion line for $tag"
done
printf 'promoted %s and latest; both read back as %s\n' "$version" "$staged"

# Control: the same step without --prefer-index=false wraps the manifest and fails its readback check.
sed 's/ --prefer-index=false//' "$artifact/promote.sh" > "$artifact/promote-index.sh"
! grep -Fq -- '--prefer-index=false' "$artifact/promote-index.sh" || fail 'control still carries --prefer-index=false'
control=0
promote "$artifact/promote-index.sh" > "$artifact/promote-index.log" 2>&1 || control=$?
if (( control == 0 )) || ! grep -Fq "not the verified $staged" "$artifact/promote-index.log"; then
    cat "$artifact/promote-index.log" >&2
    fail "control without --prefer-index=false exited $control without the digest mismatch"
fi
printf 'control without --prefer-index=false: exit %s, %s\n' "$control" "$(grep -F 'not the verified' "$artifact/promote-index.log")"
echo '1 case passed: workflow promotion step copied the staged manifest by digest to the version and latest, index control refused'
