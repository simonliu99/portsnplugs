#!/bin/bash
set -euo pipefail
umask 077

image=$1
run=$2
project=$3
printf 'revision %s tree %s\n' "$(git rev-parse HEAD)" "$(git rev-parse 'HEAD^{tree}')"
artifact="$run/docs-smoke"
mkdir "$artifact"

python3 - <<'PY'
import re
import shlex
from pathlib import Path

guide = Path("docs/DEPLOYMENT.md").read_text()
readme = Path("README.md").read_text()
qualification = guide.split("\n## Source qualification\n", 1)[1].split("\n## ", 1)[0]
rows = [line.strip("|").split("|") for line in qualification.splitlines() if line.startswith("|")]
assert len(rows) == 7 and all(len(row) == 4 for row in rows)
assert tuple(cell.strip() for cell in rows[0]) == (
    "Source", "Synthetic fixture", "Captured snapshot", "Live qualification",
)
sources = {row[0].strip(): [cell.strip() for cell in row[1:]] for row in rows[2:]}
assert set(sources) == {"Switch", "PDU", "UPS", "Metrics", "BMC"}
assert "synthetic" in sources["Switch"][1].lower()
assert all(cells[1] == "No device capture" for source, cells in sources.items() if source != "Switch")
assert all(cells[2].startswith("Pending ") for cells in sources.values())

owner = guide.split("\n## Owner qualification\n", 1)[1]
for row, script in [("O1", "staff-access.sh"), ("O2", "nfs-backup.sh")]:
    section = re.search(rf"^### {row} [^\n]+\n\n(.+?)(?=^### |\Z)", owner, re.M | re.S)
    assert section, row
    assert section[1].startswith("**Open.**"), row
    assert f"deploy/checks/{script}" in section[1], row
    assert "~/portsnplugs-checks/3/" in section[1], row
    assert Path("deploy/checks", script).is_file()

for anchor in ("loopback-demo", "back-up-and-restore", "recover-access-and-readers"):
    assert f"docs/DEPLOYMENT.md#{anchor}" in readme, anchor

assert "](CONTRIBUTING.md)" in readme and Path("CONTRIBUTING.md").is_file()
assert "| `training` | Training Inventory (`training-inventory`) |" in guide
assert "\n## Live site and snapshot import\n" in guide and "(#live-site-and-snapshot-import)" in guide

def recipe(section):
    heading = f"\n## {section}\n"
    assert heading in guide, f"Missing {section} guide section"
    section_text = guide.split(heading, 1)[1].split("\n## ", 1)[0]
    block = re.search(r"```sh\n(.+?)\n```", section_text, re.S)
    assert block, f"Missing {section} command"
    return section_text, shlex.split(block[1].replace("\\\n", "").splitlines()[-1])

stage, pull_command = recipe("Stage the image")
assert re.search(r"^export PORTSNPLUGS_IMAGE=ghcr\.io/simonliu99/portsnplugs:edge$", stage, re.M), (
    "Stage the image must select the published edge image"
)
assert pull_command == ["docker", "pull", "--platform", "linux/amd64", "$PORTSNPLUGS_IMAGE"], (
    "Stage the image must explicitly pull the published Linux amd64 image"
)

export, export_command = recipe("Export inventory")
assert "protected local staging directory" in export and "`0700`" in export
volume_cli = ["hub", "python", "-m", "hub.cli", "--database", "/data/inventory.db", "--fixture", "$PORTSNPLUGS_FIXTURE"]
run = ["run", "--rm", "--no-deps", "--pull", "never", "--volume"]
assert export_command == [
    "demo_compose", *run, "$INVENTORY_EXPORT_DIR:/inventory-export", *volume_cli,
    "export", "--file", "/inventory-export/site.yaml", "--operator", "$INVENTORY_EXPORT_OPERATOR",
], "Export must use the source project with writable staging"
_, seed_command = recipe("Seed and edit inventory")
assert seed_command == [
    "staff_compose", *run, "$SEED_FILE:/input/site.yaml:ro", *volume_cli,
    "seed", "--file", "/input/site.yaml", "--operator", "staff-admin",
], "Seed must use the destination project with read-only input"

recovery = guide.split("\n## Recover access and readers\n", 1)[1].split("\n## ", 1)[0]
helper = re.search(r"^recovery_cli\(\) \{\n(.+?)\n\}", recovery, re.M | re.S)
assert helper and shlex.split(helper[1].replace("\\\n", "")) == [
    "recovery_compose", "exec", "hub", "python", "-m", "hub.cli",
    "--database", "/data/inventory.db", "--fixture", "$PORTSNPLUGS_FIXTURE", "$@",
], "The recovery guide must use the staged interactive exec command"
start = recovery.find("recovery_compose up -d --wait --no-build --pull never hub")
assert 0 <= start < helper.start(), "Start the restored hub before invoking the recovery CLI"
assert 'recovery_cli login re-enable "$RECOVERY_USER" --operator staff-admin' in recovery[helper.end():]
print("Verified image staging, source qualification, open owner rows, README links, and the export, seed, and recovery commands")
PY

# Use the documented Compose demo and host recovery commands on the same staged image.
deploy/tests/portability.sh "$image" "$artifact" "$project-docs" demo-dual
deploy/tests/recovery.sh "$image" "$artifact" "$project-docs" staff
echo '3 checks passed: operator guide, staged demo, and staged CLI recovery'
