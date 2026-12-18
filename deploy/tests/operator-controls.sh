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

cat > "$artifact/stray.yaml" <<YAML
services:
  hub:
    environment:
      PORTSNPLUGS_TEST_OPERATOR_CONTROLS: /run/operator-controls.json
      PORTSNPLUGS_MACHINE_API: "1"
    volumes:
      - "$artifact/stray.json:/run/operator-controls.json:ro"
YAML
printf '%s\n' '{"test":"synthetic"}' > "$artifact/stray.json"
chmod 0644 "$artifact/stray.json"
compose+=(-f "$artifact/stray.yaml")
if [[ "$profile" == demo ]]; then
    run_cli init
    run_cli seed --operator synthetic-stock
    cli_args=(--fixture dual)
else
    cli_args=(--site /app/fixtures/generic/site.json)
fi
start_service hub
assert_loopback hub
"${compose[@]}" exec -T hub python -c '
from importlib.util import find_spec
from pathlib import Path
assert find_spec("hub.tests") is None
assert Path("/app/web/dist/index.html").is_file()
assert not any("operator-controls" in str(p) for p in Path("/app").rglob("*"))
assert Path("/run/operator-controls.json").is_file()
'
username=synthetic-editor
password=$("$python" -c 'from secrets import token_urlsafe; print(token_urlsafe(32))')
printf '%s\n' "$password" | "${compose[@]}" exec -T hub python -m hub.cli \
    --database /data/inventory.db "${cli_args[@]}" accounts create "$username" --role editor --operator synthetic-stock
machine=$("$python" -c '
import sys
from deploy.tests.machine_probe import MARKER
from deploy.tests.machine_pty import run_pty

args = sys.argv[1:]
split = args.index("--")
rc, terminal = run_pty([
    *args[:split], "exec", "hub", "python", "-m", "hub.cli",
    "--database", "/data/inventory.db", *args[split + 1:], "machine-credentials",
    "issue", "synthetic-stock", "--operator", "synthetic-stock",
])
match = MARKER.search(terminal)
if rc or match is None:
    raise SystemExit("Synthetic machine credential was not issued on its terminal")
print(match[1].decode("ascii"))
' "${compose[@]}" -- "${cli_args[@]}")
printf '%s\n%s\n' "$password" "$machine" | run_browser_test deploy/tests/operator-controls.cjs \
    "$PORTSNPLUGS_ORIGIN" "$artifact" "$username"
result="1 packaged $profile case passed: layout, signed-in stock reads and synthetic route refusal"
