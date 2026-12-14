#!/bin/bash
set -euo pipefail
umask 077

refuse() {
    printf 'O2 refused: %s\n' "$1" >&2
    exit 1
}

: "${O2_SOURCE_PROJECT:?Set O2_SOURCE_PROJECT to the running staff Compose project}"
: "${O2_RESTORE_PROJECT:?Set O2_RESTORE_PROJECT to a new test Compose project}"
: "${O2_STAGING_DIR:?Set O2_STAGING_DIR to a protected local directory writable by the runtime UID}"
: "${O2_NFS_DIR:?Set O2_NFS_DIR to the absolute mounted export root}"
: "${O2_NFS_SOURCE:?Set O2_NFS_SOURCE to the approved export source as shown by findmnt}"
: "${O2_RECIPIENT:?Set O2_RECIPIENT to the public age recipient}"
: "${O2_IDENTITY:?Set O2_IDENTITY to the protected local age identity readable by the restore CLI}"
: "${O2_OPERATOR:?Set O2_OPERATOR to the host operator label}"
: "${PORTSNPLUGS_IMAGE:?Set PORTSNPLUGS_IMAGE to the staged image used by the running hub}"
: "${PORTSNPLUGS_FIXTURE:?Set PORTSNPLUGS_FIXTURE to the source fixture}"
: "${PORTSNPLUGS_ORIGIN:?Set PORTSNPLUGS_ORIGIN to the configured staff browser origin}"
: "${PORTSNPLUGS_SOCKET_DIR:?Set PORTSNPLUGS_SOCKET_DIR to the staff socket directory}"
[[ "$(uname -s)" == Linux ]] || refuse 'Run the NFS check on Linux.'
[[ "$O2_SOURCE_PROJECT" != "$O2_RESTORE_PROJECT" ]] || refuse 'Use a separate project for the test restore.'
for directory in "$O2_STAGING_DIR" "$O2_NFS_DIR"; do
    [[ "$directory" == /* && -d "$directory" && ! -L "$directory" ]] || refuse 'Use real, absolute staging and NFS directories.'
done
[[ "$O2_IDENTITY" == /* && -f "$O2_IDENTITY" && ! -L "$O2_IDENTITY" ]] || refuse 'Use the absolute path of the protected identity file.'
staging=$(realpath -e -- "$O2_STAGING_DIR")
identity=$(realpath -e -- "$O2_IDENTITY")
[[ "$identity" != "$staging/"* ]] || refuse 'Keep the identity file outside backup staging.'
for local_path in "$staging" "$identity"; do
    filesystem=$(findmnt --noheadings --raw --target "$local_path" --output FSTYPE)
    [[ "$filesystem" != nfs && "$filesystem" != nfs4 ]] || refuse 'Keep staging and the recovery key on local filesystems.'
done

checks="$HOME/portsnplugs-checks/3"
mkdir -p "$checks"
evidence=$(mktemp -d "$checks/o2.XXXXXXXX")
printf 'Evidence %s/result.log\n' "$evidence"
exec > "$evidence/result.log" 2>&1
printf 'O2 %s\n' "$(TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M:%S %Z')"

mount=$(findmnt --mountpoint "$O2_NFS_DIR" --noheadings --raw --output FSTYPE,SOURCE) || refuse 'O2_NFS_DIR must be a mounted export root.'
[[ "$mount" != *$'\n'* ]] || refuse 'The NFS directory resolves to multiple mounts.'
read -r filesystem source <<< "$mount"
[[ "$filesystem" == nfs || "$filesystem" == nfs4 ]] || refuse 'O2_NFS_DIR must have filesystem type nfs or nfs4.'
[[ "$source" == "$O2_NFS_SOURCE" ]] || refuse 'The mounted export does not match O2_NFS_SOURCE.'
printf 'Verified %s mount and exact approved source\n' "$filesystem"

live=(docker compose -p "$O2_SOURCE_PROJECT" -f deploy/compose.staff.yaml)
fresh=(docker compose -p "$O2_RESTORE_PROJECT" -f deploy/compose.staff.yaml)
cli=(hub python -m hub.cli --database /data/inventory.db --fixture "$PORTSNPLUGS_FIXTURE")
image_id=$(docker image inspect --format '{{.Id}}' "$PORTSNPLUGS_IMAGE")
container=$("${live[@]}" ps --status running --quiet hub)
[[ -n "$container" && "$(docker inspect --format '{{.Image}}' "$container")" == "$image_id" ]] || refuse 'The source hub is not running the staged image.'
printf 'Staged image %s\n' "$image_id"
existing_volumes=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$O2_RESTORE_PROJECT")
[[ -z "$existing_volumes" ]] || refuse 'The test restore project already has volumes.'

"${live[@]}" run --rm --no-deps --pull never -T \
    --volume "$staging:/staging" --volume "$O2_NFS_DIR:/nfs" "${cli[@]}" \
    backup --staging-dir /staging --recipient "$O2_RECIPIENT" --nfs-dir /nfs --nfs-source "$O2_NFS_SOURCE" > "$evidence/backup.log"
backup_output=$(cat "$evidence/backup.log")
local_line=${backup_output%%$'\n'*}
staged=${local_line#Backup: }
[[ "$local_line" == "Backup: $staged" ]] || refuse 'Backup did not report a local ciphertext path.'
[[ "${backup_output#*$'\n'}" == "NFS backup: /nfs/${staged##*/}" ]] || refuse 'Backup did not report matching NFS publication.'
[[ "$staged" =~ ^/staging/[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || refuse 'Backup reported a ciphertext path outside the expected staging directory.'

# Retrieve only the ciphertext, comparing the local, exported, and retrieved copies.
retrieved=$("${live[@]}" run --rm --no-deps --pull never -T \
    --volume "$staging:/staging" --volume "$O2_NFS_DIR:/nfs:ro" hub python - "$staged" <<'PY'
import os
import shutil
import sys
from hashlib import file_digest
from pathlib import Path
from tempfile import mkdtemp

os.umask(0o077)
staged = Path(sys.argv[1])
exported = Path("/nfs") / staged.name
retrieved = Path(mkdtemp(prefix="retrieved-", dir=staged.parent)) / staged.name
with exported.open("rb") as source, retrieved.open("xb") as target:
    shutil.copyfileobj(source, target)

def checksum(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()

digest = checksum(staged)
assert checksum(exported) == digest == checksum(retrieved), "Ciphertext checksum mismatch"
print(f"Matching ciphertext SHA-256 {digest}", file=sys.stderr)
print(retrieved)
PY
)
[[ "$retrieved" =~ ^/staging/retrieved-[a-zA-Z0-9_-]+/[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || refuse 'Unexpected local path for the retrieved ciphertext.'

"${fresh[@]}" run --rm --no-deps --pull never -T \
    --volume "$staging:/staging:ro" --volume "$identity:/recovery/identity:ro" "${cli[@]}" \
    restore --artifact "$retrieved" --identity /recovery/identity --operator "$O2_OPERATOR"
"${fresh[@]}" run --rm --no-deps --pull never -T hub python - <<'PY'
import sqlite3
from contextlib import closing

with closing(sqlite3.connect("file:/data/inventory.db?mode=ro", uri=True)) as db:
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    assert db.execute("SELECT COUNT(*) FROM site").fetchone() == (1,)
PY
printf 'PASS ciphertext copied and retrieved from approved NFS mount and restored into isolated local project %s\n' \
    "$O2_RESTORE_PROJECT"
