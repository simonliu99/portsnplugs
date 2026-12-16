#!/bin/bash
# The image-inputs case: the committed base, Debian and wheel pins; the staged image's installed versions and
# apt sources; an uncached linux/amd64 install of the runtime stage; and build refusals for an unavailable
# base digest, a nonexistent Debian version, a mismatched wheel hash and a lock without hashes. Each refusal
# builds the runtime stage from a case-local context copied from this checkout and must leave no image.
set -euo pipefail
umask 077

image=$1
run=$2
project=$3
artifact="$run/image-inputs"
mkdir "$artifact"
tags=()
cleanup() {
    local status=$? tag
    trap - EXIT
    for tag in ${tags[@]+"${tags[@]}"}; do
        if docker image inspect "$tag" > /dev/null 2>&1; then docker image rm "$tag" > /dev/null || status=1; fi
    done
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'exit 124' ALRM

fail() {
    printf 'image inputs: %s\n' "$1" >&2
    exit 1
}

# B1, B2, B3: the committed pins are complete and well formed, offline.
python3 scripts/image-inputs static | tee "$artifact/static.txt"

# B1: a refused missing-base build exited nonzero, left no image, started no runtime stage step and carries the
# resolver's not-found diagnostic on the line naming the exact base reference. The digest also appears in the
# metadata progress line before resolution, so the digest alone does not show the resolver answered.
runtime_base=$(grep -E -o '^FROM python:[^ ]+' deploy/Dockerfile | cut -d' ' -f2)
missing="${runtime_base%@*}@sha256:$(printf '0%.0s' {1..64})"
missing_base_refused() {
    local name=$1 status=$2
    if (( status == 0 )); then fail "$name: build succeeded"; fi
    if docker image inspect "portsnplugs-inputs:$project-$name" > /dev/null 2>&1; then
        fail "$name: the refused build left an image"
    fi
    if ! awk -v want="ERROR: docker.io/library/$missing: not found" '{ sub(/^#[0-9]+ /, "") } $0 == want { found = 1 }
        END { exit !found }' "$artifact/$name.log"; then
        tail -n 25 "$artifact/$name.log" >&2
        fail "$name: build exited $status without the resolver's not-found diagnostic for docker.io/library/$missing"
    fi
    if grep -Eq '\[runtime +[0-9]+/[0-9]+\] RUN' "$artifact/$name.log"; then
        fail "$name: a runtime stage step started before the base resolved"
    fi
    printf '%s: refused (exit %s) with the resolver not-found diagnostic for %s; no runtime stage step started\n' \
        "$name" "$status" "$missing"
}
# Two resolver transcripts with the recorded progress heading through the same check: the recorded not-found
# response satisfies it, and a DNS failure that names the digest only in the heading fails it.
heading="#2 [internal] load metadata for docker.io/library/$missing"
printf '%s\n' "$heading" "#2 ERROR: docker.io/library/$missing: not found" > "$artifact/transcript-not-found.log"
printf '%s\n' "$heading" '#2 ERROR: failed to do request: dial tcp: lookup registry-1.docker.io: no such host' \
    > "$artifact/transcript-dns.log"
missing_base_refused transcript-not-found 1
if (missing_base_refused transcript-dns 1) 2> "$artifact/transcript-dns.err"; then
    fail 'transcript-dns: a DNS failure without the not-found diagnostic was accepted'
fi
absent="transcript-dns: build exited 1 without the resolver's not-found diagnostic for docker.io/library/$missing"
if ! grep -Fq -- "$absent" "$artifact/transcript-dns.err"; then
    cat "$artifact/transcript-dns.err" >&2
    fail 'transcript-dns: no report of the absent diagnostic'
fi
echo "transcript-dns: refused, reporting the absent resolver not-found diagnostic"

# B2: the staged image consumed only the frozen sources and holds exactly the pinned packages.
docker run --rm --pull never --network none --entrypoint sh "$image" -c \
    'ls -A /etc/apt/sources.list.d; if [ -e /etc/apt/sources.list ]; then echo sources.list; fi' > "$artifact/sources.txt"
[[ "$(cat "$artifact/sources.txt")" == snapshot.sources ]] ||
    fail "staged image apt sources are [$(tr '\n' ' ' < "$artifact/sources.txt")], expected snapshot.sources only"
docker run --rm --pull never --network none --entrypoint cat "$image" /etc/apt/sources.list.d/snapshot.sources \
    > "$artifact/snapshot.sources"
cmp "$artifact/snapshot.sources" deploy/debian/snapshot.sources ||
    fail 'staged image snapshot.sources differs from deploy/debian'
read -r -a names <<< "$(cut -d= -f1 deploy/debian/packages | tr '\n' ' ')"
# Each helper takes optional run options and then the image, so the entrypoint precedes them.
installed() {
    docker run --rm --pull never --network none --entrypoint dpkg-query "$@" \
        --show --showformat '${Package}=${Version}\n' "${names[@]}" | sort
}
read -r -a pins <<< "$(grep -E -o '^[A-Za-z0-9][A-Za-z0-9._-]*==[^ ]+' hub/requirements.lock | tr '\n' ' ')"
wheels() {
    docker run --rm --pull never --network none --entrypoint python "$@" -c '
import sys
from importlib.metadata import version

wrong = [pin for pin in sys.argv[1:] if version(pin.split("==")[0]) != pin.split("==")[1]]
if wrong:
    raise SystemExit(f"installed versions differ from the lock: {wrong}")
print(f"{len(sys.argv) - 1} locked Python packages installed at their pinned versions")
' "${pins[@]}"
}
installed "$image" > "$artifact/installed.txt"
sort deploy/debian/packages | diff -u - "$artifact/installed.txt" ||
    fail 'staged image Debian package versions differ from deploy/debian/packages'
printf 'staged image: frozen snapshot sources only; installed %s\n' "$(tr '\n' ' ' < "$artifact/installed.txt")"
wheels "$image"

# A runtime-stage build context copied from this checkout's build inputs, with one optional replacement.
context() {
    local name=$1 directory="$artifact/context-$1"
    (umask 022 && mkdir -p "$directory/deploy/debian" "$directory/hub")
    cp -p deploy/Dockerfile "$directory/deploy/Dockerfile"
    cp -p deploy/debian/install.py deploy/debian/packages deploy/debian/snapshot.sources "$directory/deploy/debian/"
    cp -p hub/requirements.lock "$directory/hub/requirements.lock"
    if (( $# == 4 )); then
        python3 - "$directory/$2" "$3" "$4" <<'PY'
import sys
from pathlib import Path

path, old, new = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
assert text.count(old) == 1, f"{path}: expected one {old!r}"
path.write_text(text.replace(old, new))
PY
    fi
}
build() {
    local name=$1 status=0
    shift
    tags+=("portsnplugs-inputs:$project-$name")
    docker build --progress plain --target runtime --tag "portsnplugs-inputs:$project-$name" "$@" \
        --file "$artifact/context-$name/deploy/Dockerfile" "$artifact/context-$name" > "$artifact/$name.log" 2>&1 ||
        status=$?
    return "$status"
}
# Require a refused build with each expected diagnostic and no resulting image.
refused() {
    local name=$1 status=0 expected
    shift
    build "$name" || status=$?
    if (( status == 0 )); then fail "$name: build succeeded"; fi
    if docker image inspect "portsnplugs-inputs:$project-$name" > /dev/null 2>&1; then
        fail "$name: the refused build left an image"
    fi
    for expected in "$@"; do
        if ! grep -Fq -- "$expected" "$artifact/$name.log"; then
            tail -n 25 "$artifact/$name.log" >&2
            fail "$name: build exited $status without: $expected"
        fi
    done
    printf '%s: refused (exit %s) with: %s\n' "$name" "$status" "$*"
}

# B1: an unavailable base digest fails at resolution, before its stage starts.
context missing-base deploy/Dockerfile "FROM $runtime_base" "FROM $missing"
status=0
build missing-base || status=$?
missing_base_refused missing-base "$status"

# B2: apt refuses a version the frozen snapshot does not hold; the staged build above is the good request.
openssl_pin=$(grep -E '^openssl=' deploy/debian/packages)
context nonexistent-openssl deploy/debian/packages "$openssl_pin" 'openssl=0.0.0-0~nonexistent'
refused nonexistent-openssl "E: Version '0.0.0-0~nonexistent' for 'openssl' was not found"

# B3: every approved hash for one pin replaced by a distinct wrong SHA-256, same package and version.
context wrong-hash
read -r target first_wrong <<< "$(python3 - "$artifact/context-wrong-hash/hub/requirements.lock" <<'PY'
import hashlib
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text()
name, version, block = re.search(r"^(idna)==(\S+)((?: \\\n    --hash=sha256:[0-9a-f]{64})+)", text, re.M).groups()
wrong = []
for number, digest in enumerate(re.findall(r"[0-9a-f]{64}", block), 1):
    wrong.append(hashlib.sha256(f"wrong-{number}".encode()).hexdigest())
    assert text.count(digest) == 1
    text = text.replace(digest, wrong[-1])
path.write_text(text)
print(f"{name}=={version}", wrong[0])
PY
)"
refused wrong-hash 'THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE' \
    "$target from https://files.pythonhosted.org/" "Expected sha256 $first_wrong"

# B3: a lock with no hashes at all, where only --require-hashes enforces hash checking.
context missing-hashes
python3 - "$artifact/context-missing-hashes/hub/requirements.lock" <<'PY'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = re.sub(r" \\\n    --hash=sha256:[0-9a-f]{64}", "", path.read_text())
assert "--hash" not in text and "==" in text
path.write_text(text)
PY
refused missing-hashes 'Hashes are required in --require-hashes mode, but they are missing from some requirements'

# B1, B2, B3: the release architecture's runtime stage installs from scratch from the same inputs.
context release-amd64
build release-amd64 --platform linux/amd64 --no-cache || {
    tail -n 25 "$artifact/release-amd64.log" >&2
    fail 'release-amd64: uncached linux/amd64 runtime build failed'
}
installed --platform linux/amd64 "portsnplugs-inputs:$project-release-amd64" > "$artifact/installed-amd64.txt"
sort deploy/debian/packages | diff -u - "$artifact/installed-amd64.txt" ||
    fail 'linux/amd64 Debian package versions differ from deploy/debian/packages'
wheels --platform linux/amd64 "portsnplugs-inputs:$project-release-amd64"
docker run --rm --pull never --network none --platform linux/amd64 --entrypoint python \
    "portsnplugs-inputs:$project-release-amd64" -m pip check
echo 'release-amd64: uncached linux/amd64 runtime stage installed the pinned packages and wheels'
echo '1 case passed: pinned bases, frozen Debian sources and pins, hashed wheels on arm64 and amd64, 4 build refusals'
