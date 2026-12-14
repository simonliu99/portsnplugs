#!/bin/bash
set -euo pipefail
umask 077

source deploy/tests/support.sh
configure_test staff "$1" "$2/staff-socket" "$3-staff-socket"
prepare_staff_socket
run_cli init
start_service hub

container=$("${compose[@]}" ps --quiet hub)
docker inspect "$container" | python3 -c '
import json
import sys

subject, = json.load(sys.stdin)
assert subject["HostConfig"]["NetworkMode"] == "none"
assert not subject["HostConfig"]["PublishAllPorts"]
assert not subject["HostConfig"]["PortBindings"]
assert not subject["NetworkSettings"]["Ports"]
'
"${compose[@]}" exec -T hub python - <<'PY'
from pathlib import Path

tables = [Path("/proc/net/tcp"), Path("/proc/net/tcp6")]
assert tables[0].is_file()
for table in tables:
    if table.exists():
        rows = table.read_text().splitlines()[1:]
        assert not any(row.split()[3] == "0A" for row in rows), table
PY

volume=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/run/portsnplugs/staff"}}{{.Name}}{{end}}{{end}}' "$container")
[[ -n "$volume" ]]
probe=(docker run --init --rm -i --network none --pull never
    --label "portsnplugs.test=$project" --mount "type=volume,source=$volume,target=/run/portsnplugs/staff,readonly")
"${probe[@]}" --user 10002:21002 --group-add 21001 "$image" python - staff "$PORTSNPLUGS_ORIGIN" < deploy/tests/socket-access.py
"${probe[@]}" --user 10003:21003 "$image" python - outsider "$PORTSNPLUGS_ORIGIN" < deploy/tests/socket-access.py
result='3 cases passed: staff-group traversal and canonical UDS readiness, unrelated identity denied, no staff network or TCP listener'
