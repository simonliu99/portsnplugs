#!/bin/bash
# The promotion case: replay the workflow's own promotion step against a credential-free local registry.
# The staged image's native manifest is pushed by digest, then the step copies it to the identifying tag
# and edge and reads each tag back. A control runs the same step without --prefer-index=false and must fail
# the digest equality check. The registry listens on an ephemeral loopback port and is removed on exit.
set -euo pipefail
umask 077

image=$1
run=$2
project=$3
python=$4
artifact="$run/image-promotion"
mkdir "$artifact"
registry_image=registry:3@sha256:478f5cb50b0be69cec368703677c25cfc92f69b47dc35ad0d79f797f461f00d2
name="$project-registry"
local_tag=
cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n "$local_tag" ]] && docker image inspect "$local_tag" > /dev/null 2>&1; then
        docker image rm "$local_tag" > /dev/null || status=1
    fi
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

# Stage: the staged image's single native-platform manifest, pushed and resolved by digest.
platform="linux/$(docker image inspect --format '{{.Architecture}}' "$image")"
local_tag="$repository:staged"
docker tag "$image" "$local_tag"
docker push --quiet --platform "$platform" "$local_tag" > "$artifact/push.log"
staged=$(digest_of "$local_tag")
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
"$python" - .github/workflows/image.yml "$artifact/promote.sh" <<'PY'
import sys
from pathlib import Path

import yaml

workflow = yaml.load(Path(sys.argv[1]).read_text(), Loader=yaml.BaseLoader)
step, = [step for step in workflow["jobs"]["publish"]["steps"] if step.get("name") == "Promote the verified digest"]
Path(sys.argv[2]).write_text(step["run"])
PY
revision=$(git rev-parse HEAD)
mkdir "$artifact/bin"
cat > "$artifact/bin/git" <<EOF
#!/bin/bash
if [[ \$1 == ls-remote ]]; then printf '%s\trefs/heads/master\n' '$revision'; exit 0; fi
exec $(command -v git) "\$@"
EOF
chmod 0700 "$artifact/bin/git"
promote() {
    env PATH="$artifact/bin:$PATH" REGISTRY_IMAGE="$repository" DIGEST="$staged" GITHUB_REF=refs/heads/master \
        bash --noprofile --norc -eo pipefail "$1"
}
promote "$artifact/promote.sh" > "$artifact/promote.log" 2>&1 || { cat "$artifact/promote.log" >&2; fail 'promotion step failed'; }
for tag in "$revision" edge; do
    [[ "$(digest_of "$repository:$tag")" == "$staged" ]] || fail "$tag does not resolve to $staged"
    grep -Fxq "Promoted $repository:$tag at $staged" "$artifact/promote.log" || fail "no promotion line for $tag"
done
printf 'promoted %s and edge; both read back as %s\n' "$revision" "$staged"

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
echo '1 case passed: workflow promotion step copied the staged manifest by digest to SHA and edge, index control refused'
