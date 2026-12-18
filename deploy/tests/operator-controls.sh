#!/bin/bash
set -euo pipefail
umask 077

image=$1
run=$2
base_project=$3
python=$4
if [[ $# == 4 ]]; then
    mkdir "$run/control-baseline"
    "$python" deploy/tests/operator-controls-baseline.py "$run/control-baseline" "$run/static"
    "$0" "$image" "$run" "$base_project" "$python" demo
    "$0" "$image" "$run" "$base_project" "$python" container
    printf '%s\n' '6 checks passed: four stock baseline comparisons and two packaged HTTPS profiles'
    exit
fi
profile=$5
source deploy/tests/support.sh
configure_test "$profile" "$image" "$run/control-stock-$profile" "$base_project-control-$profile"

cat > "$artifact/stray.yaml" <<'YAML'
services:
  hub:
    environment:
      PORTSNPLUGS_TEST_OPERATOR_CONTROLS: /tmp/operator-controls.json
      PORTSNPLUGS_MACHINE_API: "1"
YAML
compose+=(-f "$artifact/stray.yaml")
if [[ "$profile" == demo ]]; then
    run_cli init
    run_cli seed --operator synthetic-stock
    cli_args=(--fixture dual)
    site_id=demo-dual
    profile_id=demo:dual
else
    cli_args=(--site /app/fixtures/generic/site.json)
    site_id=$("$python" -c 'import json; print(json.load(open("fixtures/generic/site.json"))["site_id"])')
    profile_id="live:$site_id"
fi
start_service hub
assert_loopback hub
"${compose[@]}" exec -T hub python -c '
from importlib.util import find_spec
from pathlib import Path
assert find_spec("hub.tests") is None
assert Path("/app/web/dist/index.html").is_file()
assert not any("operator-controls" in str(p) for p in Path("/app").rglob("*"))
Path("/tmp/operator-controls.json").write_text("{\"test\":\"synthetic\"}")
'
username=synthetic-editor
password=$("$python" -c 'from secrets import token_urlsafe; print(token_urlsafe(32))')
printf '%s\n' "$password" | "${compose[@]}" exec -T hub python -m hub.cli \
    --database /data/inventory.db "${cli_args[@]}" accounts create "$username" --role editor --operator synthetic-stock
machine=$("${compose[@]}" exec -T hub python -c '
from io import StringIO
from pathlib import Path
import sys

from hub.auth.machine import issue_or_rotate
from hub.db import require_site
from hub.models import utc_now

database = Path("/data/inventory.db")
id_, profile = sys.argv[1:]
output = StringIO()
issue_or_rotate(database, lambda conn: require_site(conn, id_, profile), "synthetic-stock", utc_now(), 30, output,
                label="synthetic-stock")
print(output.getvalue().removeprefix("Machine credential: ").strip())
' "$site_id" "$profile_id")
printf '%s\n%s\n' "$password" "$machine" | run_browser_test deploy/tests/operator-controls.cjs \
    "$PORTSNPLUGS_ORIGIN" "$artifact" "$username"
result="1 packaged $profile case passed: layout, signed-in stock reads and synthetic route refusal"
