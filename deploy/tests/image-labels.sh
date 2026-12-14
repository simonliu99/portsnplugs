#!/bin/bash
# Check a built image's OCI revision and source labels against the revision it was built from.
set -eo pipefail

image=$1
expected=$2
revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
source=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$image")
if [[ ! $revision =~ ^[0-9a-fA-F]{40}$ || $revision != "$expected" ]]; then
    printf "OCI revision label %q does not match checked-out revision %s\n" "$revision" "$expected" >&2
    exit 1
fi
if [[ $source != https://github.com/simonliu99/portsnplugs ]]; then
    printf "Unexpected OCI source label %q\n" "$source" >&2
    exit 1
fi
printf "2 checks passed: OCI revision %s and source %s\n" "$revision" "$source"
