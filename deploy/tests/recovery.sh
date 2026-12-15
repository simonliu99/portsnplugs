#!/bin/bash
set -euo pipefail
umask 077

source deploy/tests/support.sh
configure_test container "$1" "$2/backup-compose" "$3-backup"
export PORTSNPLUGS_BACKUP_DIR="$artifact/manual"
export PORTSNPLUGS_TLS_CERT="$artifact/tls/cert.pem"
export PORTSNPLUGS_TLS_KEY="$artifact/tls/key.pem"
mkdir "$PORTSNPLUGS_BACKUP_DIR" "$artifact/stopped-backup" "$artifact/tls"

fresh_project="$project-fresh"
fresh_compose=(docker compose --project-name "$fresh_project" -f deploy/compose.yaml -f deploy/tests/compose.test.yaml)
cleanup_recovery() {
    local status=$? kind remaining
    "${fresh_compose[@]}" down --volumes --remove-orphans >&2 || status=1
    remaining=$(docker container ls --all --quiet --filter "label=com.docker.compose.project=$fresh_project") || status=1
    [[ -z "$remaining" ]] || status=1
    for kind in volume network; do
        remaining=$(docker "$kind" ls --quiet --filter "label=com.docker.compose.project=$fresh_project") || status=1
        [[ -z "$remaining" ]] || status=1
    done
    if (( status != 0 )); then result=; fi
    cleanup_test --skip-logs
}
trap cleanup_recovery EXIT

docker run --rm --network none --pull never --label "portsnplugs.test=$project" --user 0:0 \
    --volume "$PORTSNPLUGS_BACKUP_DIR:/manual" --volume "$artifact/stopped-backup:/stopped" \
    --volume "$artifact/tls:/pair" --entrypoint sh "$image" -ec '
chown 10001:10001 /manual /stopped
chmod 0700 /manual /stopped
cd /pair
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=Recovery test" \
    -addext subjectAltName=DNS:portsnplugs.localhost -keyout key.pem -out cert.pem 2>/dev/null
chmod 0644 cert.pem key.pem'

python3 deploy/tests/recovery-cli.py "$project" "$fresh_project" "$artifact"
result="1 packaged backup case passed: online backup, offline replacement, fresh restore and HTTPS sign-in"
