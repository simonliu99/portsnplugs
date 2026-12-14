#!/bin/bash
set -euo pipefail
umask 077

printf 'revision %s tree %s\n' "$(git rev-parse HEAD)" "$(git rev-parse 'HEAD^{tree}')"

python3 - <<'PY'
import re
import shlex
from pathlib import Path

guide = Path("docs/DEPLOYMENT.md").read_text()
readme = Path("README.md").read_text()
contributing = Path("CONTRIBUTING.md").read_text()
compose = Path("deploy/compose.yaml").read_text()
site, = re.findall(r"^      PORTSNPLUGS_SITE: (\S+)$", compose, re.M)


def section(text, heading, level="##"):
    marker = f"\n{level} {heading}\n"
    assert marker in text, f"Missing {heading} guide section"
    return text.split(marker, 1)[1].split(f"\n{level} ", 1)[0]


def tokens(command):
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


FENCE = re.compile(r"^```(\w*)\n(.*?)^```$", re.M | re.S)
SHELLS = {"sh", "bash", "shell", "console"}
COMMANDS = {"docker", "sudo", "hub_compose", "hub_cli", "python", "python3", "git", "curl", "openssl", "npm", "npx", "sh", "bash"}


def examples(text):
    """Yield each fenced shell line, continuations joined, and each inline code span holding a command."""
    for language, body in FENCE.findall(text):
        if language in SHELLS:
            for line in body.replace("\\\n", " ").splitlines():
                if line.strip() and not line.lstrip().startswith("#"):
                    yield line.strip()
    for span in re.findall(r"`([^`\n]+)`", FENCE.sub("", text)):
        words = tokens(span)
        if words and (words[0] in COMMANDS or any("hub.cli" in word or "hub_cli" in word for word in words)):
            yield span


# Start: the empty-folder rule, the platform, and pull immediately before up.
start = section(guide, "Start")
assert "`linux/amd64`" in start, "Start must name linux/amd64"
assert "Start with a new, empty data folder" in start, "Start must require an empty data folder"
start_block, = [body for language, body in FENCE.findall(start) if language == "sh"]
assert [tokens(line) for line in start_block.splitlines()] == [
    ["PROJECT=portsnplugs"],
    ["hub_compose()", "{", "docker", "compose", "-p", "$PROJECT", "-f", "deploy/compose.yaml", "$@;", "}"],
    ["hub_compose", "pull", "hub"],
    ["hub_compose", "up", "-d", "--wait"],
], "Start must define hub_compose, then run hub_compose pull hub immediately before hub_compose up -d --wait"

# Every command naming the hub CLI is the generic helper or the account command; nothing else is documented.
helper = ["hub_compose", "exec", "hub", "python", "-m", "hub.cli", "--site", site]
FORBIDDEN = {"export", "seed", "backup", "restore", "re-enable", "commission", "import-snapshot"}
inspected = 0
seen = set()
for document in (guide, readme, contributing):
    for example in examples(document):
        inspected += 1
        words = tokens(example)
        for index, word in enumerate(words):
            name = word.split("=", 1)[0]
            if name in {"-v", "--volume", "--mount"} or word in FORBIDDEN:
                raise SystemExit(f"guide documents an unqualified maintenance command: {word}")
            if word == "run" and words[index + 1:index + 2] == ["--rm"]:
                raise SystemExit("guide documents an unqualified maintenance command: run --rm")
        if any("hub.cli" in word or "hub_cli" in word for word in words):
            if words == ["hub_cli()", "{", *helper, "$@;", "}"]:
                seen.add("helper")
            elif words[:3] == ["hub_cli", "accounts", "create"]:
                seen.add("account")
            elif (words[:4] == ["sudo", "docker", "exec", "-it"]
                  and words[5:12] == ["python", "-m", "hub.cli", "--site", site, "accounts", "create"]):
                seen.add("truenas")
            else:
                raise SystemExit(f"guide documents an unqualified maintenance command: {words[0]}")
assert seen == {"helper", "account", "truenas"}, f"Documented CLI forms not inspected: {seen}"
print(f"Inspected {inspected} command examples; the hub CLI appears only as the generic helper and account commands")

for heading in (
    "Loopback demo", "Staff Unix socket on Linux", "Trusted HTTPS fallback", "Export inventory",
    "Seed and edit inventory", "Live site and snapshot import", "Back up and restore", "Recover access and readers",
):
    assert f"\n## {heading}\n" not in guide, f"Removed guide section {heading} is present"
assert ("Export, seed from a file, backup, restore, account recovery and live-site snapshot import "
        "are not yet documented for this install.") in guide
assert ("The staff Unix socket and SSH-forward profile is removed. "
        "It has no upgrade path; start a new install with this guide.") in guide
for document in (guide, readme):
    # Character classes keep the repository-wide text check from matching these patterns.
    for pattern in (r"hub\.sock", r"ssh\s+-N", r"compose\.staff", r"deploy/check[s]", r":800[0]", r"staff_compos[e]",
                    r"not\s+an\s+initialized"):
        assert re.search(pattern, document) is None, pattern


def slug(heading):
    return re.sub(r"[^a-z0-9 -]", "", heading.strip().lower()).replace(" ", "-")


anchors = {slug(heading) for heading in re.findall(r"^#{1,6} (.+)$", guide, re.M)}
links = re.findall(r"docs/DEPLOYMENT\.md#([A-Za-z0-9-]+)", readme + contributing)
assert "docs/DEPLOYMENT.md#start" in contributing, "CONTRIBUTING must link to the guide's Start"
assert links and all(anchor in anchors for anchor in links), sorted(set(links) - anchors)
assert all(anchor in anchors for anchor in re.findall(r"\]\(#([a-z0-9-]+)\)", guide))
assert "](CONTRIBUTING.md)" in readme and Path("CONTRIBUTING.md").is_file()

assert "| `training` | Training Inventory (`training-inventory`) |" in guide
qualification = section(guide, "Source qualification")
rows = [line.strip("|").split("|") for line in qualification.splitlines() if line.startswith("|")]
assert len(rows) == 7 and all(len(row) == 4 for row in rows)
sources = {row[0].strip(): [cell.strip() for cell in row[1:]] for row in rows[2:]}
assert set(sources) == {"Switch", "PDU", "UPS", "Metrics", "BMC"}
assert all(cells[2].startswith("Pending ") for cells in sources.values())

owner = section(guide, "Owner qualification")
for row in ("OK1 TrueNAS install", "OK2 Certificate acceptance and sign-in"):
    text = section(owner, row, "###")
    assert text.lstrip().startswith("**Open.**") and text.count("Step:") == 1, row
ok3 = section(owner, "OK3 Fixed-address refusal from another device", "###")
block, = [body for language, body in FENCE.findall(ok3) if language == "sh"]
assert block == (
    ': "${NAS_IP:?Set NAS_IP to the NAS address}"\n'
    "curl -sk -o /dev/null -w '%{http_code}\\n' \"https://$NAS_IP:8443/readyz\"\n"
), block
print("Verified Start, CLI forms, removed sections, links, packaged and source tables, and OK1 to OK3")
PY
echo '1 check passed: operator guide'
