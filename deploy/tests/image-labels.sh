#!/bin/bash
# Check a built image's OCI revision, source, and license labels.
set -eo pipefail

image=$1
expected=$2
revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
source=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$image")
license=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.licenses"}}' "$image")
if [[ ! $revision =~ ^[0-9a-fA-F]{40}$ || $revision != "$expected" ]]; then
    printf "OCI revision label %q does not match checked-out revision %s\n" "$revision" "$expected" >&2
    exit 1
fi
if [[ $source != https://github.com/simonliu99/portsnplugs ]]; then
    printf "Unexpected OCI source label %q\n" "$source" >&2
    exit 1
fi
if [[ $license != AGPL-3.0-or-later ]]; then
    printf "Unexpected OCI license label %q\n" "$license" >&2
    exit 1
fi
printf "3 checks passed: OCI revision %s, source %s, and license %s\n" "$revision" "$source" "$license"
