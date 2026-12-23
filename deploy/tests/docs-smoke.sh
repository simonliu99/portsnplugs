#!/bin/bash
set -euo pipefail
umask 077

printf 'revision %s tree %s\n' "$(git rev-parse HEAD)" "$(git rev-parse 'HEAD^{tree}')"

python3 - <<'PY'
import re
import shlex
from collections import Counter
from pathlib import Path

guide = Path("docs/DEPLOYMENT.md").read_text()
readme = Path("README.md").read_text()
contributing = Path("CONTRIBUTING.md").read_text()
compose = Path("deploy/compose.yaml").read_text()
site, = re.findall(r"^      PORTSNPLUGS_SITE: (\S+)$", compose, re.M)


def section(text, heading, level="##"):
    marker = f"\n{level} {heading}\n"
    assert marker in text, f"Missing {heading} guide section"
    return re.split(rf"\n#{{1,{len(level)}}} ", text.split(marker, 1)[1], maxsplit=1)[0]


def tokens(command):
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


# Command examples are complete shell commands in standalone top-level sh fences (docs/ENGINEERING.md). Inline code
# holds identifiers, arguments, paths, expressions and example values. Markdown is not parsed: any run of three or
# more backticks or tildes must be exactly one of the two delimiter lines at column one.
RUN = re.compile(r"`{3,}|~{3,}")
OPEN, CLOSE = "```sh", "```"
SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.S)
COMMANDS = {
    "backup_compose", "bash", "cat", "cd", "chmod", "chown", "cp", "curl", "docker", "env", "export", "gh", "git", "hub_cli",
    "hub_compose", "mkdir", "mv", "node", "npm", "npx", "openssl", "pip", "podman", "python", "python3", "rm", "scp",
    "serving_compose", "sh", "source", "sqlite3", "ssh", "sudo", "tar", "wget", "zsh",
}


def fences(text):
    """Check the literal fence lines; return the sh fence bodies and the text outside them."""
    blocks, outside, body = [], [], None
    for line in text.splitlines(keepends=True):
        bare = line.rstrip("\n")
        if RUN.search(bare) and bare not in (OPEN, CLOSE):
            raise SystemExit(f"guide uses a fence line outside the sh format: {bare!r}")
        if body is None:
            if bare == OPEN:
                body = []
            elif bare == CLOSE:
                raise SystemExit("guide closes a code fence it never opened")
            else:
                outside.append(line)
        elif bare == CLOSE:
            blocks.append("".join(body))
            body = None
        elif bare == OPEN:
            raise SystemExit("guide opens a code fence inside an open fence")
        else:
            body.append(line)
    if body is not None:
        raise SystemExit("guide leaves a code fence open")
    return blocks, "".join(outside)


def inline_command(span):
    """Return whether an inline code span is a complete shell command."""
    words = tokens(span)
    while words and re.fullmatch(r"\$|[A-Za-z_][A-Za-z0-9_]*=.*", words[0]):
        words = words[1:]
    return len(words) > 1 and words[0] in COMMANDS


def examples(documents):
    """Check every document's fence lines, then yield each sh command, then check the inline code."""
    parsed = [fences(text) for text in documents]
    for blocks, _ in parsed:
        for body in blocks:
            # A backslash-newline is removed as the shell removes it, without inserting a space.
            for line in body.replace("\\\n", "").splitlines():
                if line.strip() and not line.lstrip().startswith("#"):
                    yield line.strip()
    for _, outside in parsed:
        for match in SPAN.finditer(outside):
            if "\n\n" in match[2]:
                raise SystemExit(f"guide has an inline code span across paragraphs: {match[2][:40]!r}")
            span = match[2].replace("\n", " ").strip()
            if inline_command(span):
                raise SystemExit(f"guide shows a complete command in inline code: {span}")


# Start: the empty-folder rule, the platform, and pull immediately before up.
start = section(guide, "Start")
assert "`linux/amd64`" in start, "Start must name linux/amd64"
assert "Start with a new, empty data folder" in start, "Start must require an empty data folder"
start_block, = [body for body in fences(start)[0] if "hub_compose" in body]
assert [tokens(line) for line in start_block.splitlines()] == [
    ["PROJECT=portsnplugs"],
    ["hub_compose()", "{", "docker", "compose", "-p", "$PROJECT", "-f", "deploy/compose.yaml", "$@;", "}"],
    ["hub_compose", "pull", "hub"],
    ["hub_compose", "up", "-d", "--wait"],
], "Start must define hub_compose, then run hub_compose pull hub immediately before hub_compose up -d --wait"

verify_image = section(guide, "Verify an image", level="###")
verify_command, = [tokens(command) for command in examples((verify_image,))
                   if tokens(command)[:3] == ["gh", "attestation", "verify"]]
assert verify_command[verify_command.index("--signer-workflow") + 1] == (
    "simonliu99/portsnplugs/.github/workflows/release-image.yml"
), "Verify an image must use the Release image signer for new releases"

# First account: the guide's setup-code pipeline and the CLI fallback.
first = section(guide, "Create the first account")
setup_blocks = [[tokens(line) for line in body.splitlines()] for body in fences(first)[0] if "Setup code" in body]
assert setup_blocks == [[[
    "hub_compose", "logs", "--no-log-prefix", "hub", "|", "grep", "^Setup code: ", "|", "tail", "-n", "1",
]]], "Create the first account must read the newest code with: hub_compose logs --no-log-prefix hub | grep '^Setup code: ' | tail -n 1"
first_text = " ".join(first.split())
assert "open **Accounts** to create further accounts" in first_text, "Missing the web account path"
assert "An account created with the host CLI before web setup also closes the Setup page." in first_text, (
    "Missing the CLI setup behavior"
)

# Verify the exact web export commands alongside the existing CLI forms.
helper = ["hub_compose", "exec", "hub", "python", "-m", "hub.cli", "--site", site]
machine = helper + ["machine-credentials"]
machine_commands = {
    tuple(machine + ["issue", "agent-client", "--operator", "operator"]): "machine issue",
    tuple(machine + ["list"]): "machine list",
    tuple(machine + ["rotate", "$CLIENT_ID", "--operator", "operator", "--expires-days", "14"]): "machine rotate",
    tuple(machine + ["revoke", "$CLIENT_ID", "--operator", "operator"]): "machine revoke",
}
machine_guide = section(guide, "Machine access")
assert [tuple(tokens(command)) for command in examples((machine_guide,)) if "machine-credentials" in command] == (
    list(machine_commands)
), "Machine credential examples must use the interactive Compose helper"
machine_text = " ".join(machine_guide.split())
for phrase in (
    "PORTSNPLUGS_MACHINE_API=1", "exact HTTPS origin", "verifies the configured hostname and certificate",
    "issue new credentials", "withholds stored binding identities and device keys",
    "omits all port and outlet labels",
    "Rotating a revoked public ID reactivates it with a new secret. The previous secret stays invalid.",
    "one sanitized access record per authorized machine request to the container log",
    "public client ID, route template, and final HTTP status",
    "suppresses ordinary HTTP access logging for both browser and machine requests",
):
    assert phrase in machine_text, f"Missing machine operator instruction: {phrase}"
assert "hub_compose logs --no-log-prefix hub" in examples((machine_guide,)), "Missing machine log command"
web_export = ["hub_compose", "exec", "-T", *helper[2:], "export", "--for-web", "--operator", "migration",
              "--file", "$WEB_EXPORT_STAGE/inventory.json"]
web_section = section(guide, "Move inventory to an empty site")
web_commands = [tokens(command) for command in examples((web_section,))]
assert web_commands == [
    ["("],
    ["set", "-e"],
    ["WEB_EXPORT_STAGE=$(hub_compose", "exec", "-T", "hub", "mktemp", "-d", "/tmp/portsnplugs-web-export.XXXXXXXX)"],
    ["WEB_EXPORT_DIR=$(mktemp", "-d", "${TMPDIR:-/tmp}/portsnplugs-web-export.XXXXXXXX)"],
    web_export,
    ["hub_compose", "exec", "-T", "hub", "cat", "--", "$WEB_EXPORT_STAGE/inventory.json", ">",
     "$WEB_EXPORT_DIR/inventory.json"],
    ["hub_compose", "exec", "-T", "hub", "rm", "--", "$WEB_EXPORT_STAGE/inventory.json"],
    ["hub_compose", "exec", "-T", "hub", "rmdir", "--", "$WEB_EXPORT_STAGE"],
    ["printf", r"%s\n", "$WEB_EXPORT_DIR/inventory.json"],
    [")"],
], "Documented web export staging, export, copy and cleanup must match the staged container case"
run = ["run", "--rm", "--no-deps", "-T", "--pull", "never", "hub", *helper[3:]]
manual = ["backup_compose", *run, "backup", "--directory", "/backups"]
nightly = [*manual, "--keep", "7"]
pinned = ["backup_compose", "-f", "$BACKUP_OVERRIDE", *manual[1:]]
recover = ["hub_compose", "-f", "deploy/compose.restore.yaml", *run,
           "restore", "--artifact", "/restore/backup.db", "--operator", "recovery"]
replace = [*recover, "--replace"]
maintenance = Counter(map(tuple, (manual, manual, nightly, pinned, recover, replace)))
manual_dir = ["export", "PORTSNPLUGS_BACKUP_DIR=/srv/portsnplugs-backups/manual"]
nightly_dir = ["export", "PORTSNPLUGS_BACKUP_DIR=/srv/portsnplugs-backups/nightly"]
restore_file = ["export", "PORTSNPLUGS_RESTORE_FILE=/srv/portsnplugs-backups/manual/portsnplugs-selected.db"]
tls_cert = ["export", "PORTSNPLUGS_TLS_CERT=/srv/portsnplugs/tls/cert.pem"]
tls_key = ["export", "PORTSNPLUGS_TLS_KEY=/srv/portsnplugs/tls/key.pem"]
snmpv3_key = ["export", "PORTSNPLUGS_SNMPV3_KEY_DIR=/srv/portsnplugs-keys/snmpv3"]
stop = ["serving_compose", "stop", "hub"]
running = ["RUNNING_CONTAINER=$(serving_compose", "ps", "-q", "--status", "running", "hub)"]
stopped = ["test", "-z", "$RUNNING_CONTAINER"]


def verify_backup_guide(document):
    def commands(heading, level="##"):
        return [tokens(line) for line in examples((section(document, heading, level),))]

    backup = [tokens(line) for line in examples((section(document, "Back up").split("\n### ", 1)[0],))]
    assert backup[-2:] == [
        ["backup_compose()", "{", "hub_compose", "-f", "deploy/compose.backup.yaml", "$@;", "}"], manual,
    ], "backup command must use the maintenance override only"
    assert manual_dir in backup, "manual copy destination"
    assert commands("Nightly backup", "###") == [nightly_dir, nightly], "scheduled keep"

    upgrade = commands("Upgrade")
    deployed_pull = ["registry)", "serving_compose", "pull", "hub", ";;"]
    assert pinned in upgrade and deployed_pull in upgrade, "backup before pull"
    gate = upgrade.index(pinned)
    assert upgrade.index(["set", "-eu"]) < gate < upgrade.index(deployed_pull), "backup before pull"
    assert manual_dir in upgrade[:gate], "upgrade backup outside rotation"
    assert all(
        "up" not in command and "build" not in command and
        ("pull" not in command or command == ["docker", "pull", "$PORTSNPLUGS_FIRST_BACKUP_IMAGE"])
        for command in upgrade[:gate]
    ), "backup before pull"

    image_file = ["printf", r'services:\n  hub:\n    image: "%s"\n', "$BACKUP_IMAGE", ">", "$BACKUP_OVERRIDE"]
    image_steps = [
        ["RUNNING_CONTAINER=$(serving_compose", "ps", "-q", "hub)"],
        ["RUNNING_IMAGE=$(docker", "inspect", "--format", "{{.Image}}", "$RUNNING_CONTAINER)"],
        ["docker", "image", "tag", "$RUNNING_IMAGE", "$ROLLBACK_IMAGE"],
        ["BACKUP_IMAGE=$ROLLBACK_IMAGE"],
        ["docker", "pull", "$PORTSNPLUGS_FIRST_BACKUP_IMAGE"],
        ["BACKUP_IMAGE=$PORTSNPLUGS_FIRST_BACKUP_IMAGE"],
        image_file,
        pinned,
    ]
    assert all(step in upgrade for step in image_steps), "first upgrade backup image"
    positions = [upgrade.index(step) for step in image_steps]
    assert positions == sorted(set(positions)), "first upgrade backup image"
    assert sum("$BACKUP_OVERRIDE" in command and ("run" in command or "up" in command) for command in upgrade) == 1, (
        "first upgrade backup image"
    )
    assert ["serving_compose", "up", "-d", "--wait", "--pull", "never", "hub"] in upgrade[gate + 1:], "backup before up"

    fresh, occupied = (
        [tokens(line) for line in body.splitlines() if line.strip()]
        for body in fences(section(document, "Restore"))[0]
    )
    for flow in (fresh, occupied):
        actual, = [command for command in flow if "restore" in command]
        assert actual[:3] == recover[:3] and "deploy/compose.tls.yaml" not in actual, (
            "serving override excluded from restore"
        )
        assert flow[-2] == ["serving_compose", "up", "-d", "--wait", "--pull", "never", "hub"], (
            "restored hub starts with serving settings"
        )
        assert flow[-3] == actual
    assert fresh[-3] == recover and "--replace" not in fresh[-3], "fresh restore must omit --replace"
    assert occupied[:5] == [["("], ["set", "-eu"], stop, running, stopped], "failed stop verification aborts restore"
    assert occupied[5:7] == [manual_dir, manual], "backup before replace"
    assert occupied[-3] == replace, "backup before replace requires --replace"
    local = section(document, "Local build")
    assert "For an empty volume" in local and "[Upgrade](#upgrade)" in local and "[Start](#start)" not in local, (
        "local build upgrade path"
    )


verify_backup_guide(guide)
FORBIDDEN = {"export", "seed", "backup", "restore", "re-enable", "commission", "import-snapshot"}


def scan(documents):
    """Check every command example; return how many were inspected and which hub CLI forms appeared."""
    inspected = 0
    seen = set()
    remaining = maintenance.copy()
    for example in examples(documents):
        inspected += 1
        words = tokens(example)
        qualified = tuple(words)
        if remaining[qualified] > 0:
            remaining[qualified] -= 1
            continue
        if words in (manual_dir, nightly_dir, restore_file, tls_cert, tls_key, snmpv3_key):
            continue
        if words == web_export:
            seen.add("web export")
            continue
        if qualified in machine_commands:
            seen.add(machine_commands[qualified])
            continue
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
            else:
                raise SystemExit(f"guide documents an unqualified maintenance command: {words[0]}")
    assert not any(remaining.values()), "Missing qualified backup or restore example"
    return inspected, seen


inspected, seen = scan((guide, readme, contributing))
assert seen == {"helper", "account", "web export", *machine_commands.values()}, (
    f"Documented CLI forms not inspected: {seen}"
)
assert "scripts/check" in examples((contributing,)), "CONTRIBUTING must show the portable check in a sh fence"
contribution_policy = " ".join(section(contributing, "Run maintainer checks on contributions").split())
assert "runs checkout code and package hooks on the worker host." in contribution_policy, "name worker host execution"
assert "reviewing and explicitly trusting" in contribution_policy, "require maintainer review and explicit trust"
assert (
    "the exact contributor commit to be executed, including workflow, build and dependency inputs and tests."
    in contribution_policy
), "require review of the exact commit and its execution inputs"
assert "Review and establish trust again when the commit changes." in contribution_policy, "require review on commit change"
assert "contributor commits included in the merge-tree gate." in contribution_policy, "apply the rule to the merge-tree gate"
assert "Use the hosted pull request checks for submissions awaiting that trust decision." in contribution_policy, (
    "direct submissions awaiting trust to hosted checks"
)
print(f"Inspected {inspected} command examples and verified the account and web export forms")

# Synthetic controls: the scanner reads each added section as Markdown text only.
F = "`" * 3
MAINTENANCE = "guide documents an unqualified maintenance command: "
OUTSIDE = "guide uses a fence line outside the sh format: "
CONTROLS = (
    ("continued account command", f"{F}sh\nhub_cli accounts create admin \\\n  --role viewer --operator setup\n{F}\n",
     "accepted"),
    ("fenced export", f"{F}sh\nhub_cli export --file /tmp/site.yaml\n{F}\n", MAINTENANCE + "export"),
    ("qualified web export", f"{F}sh\n{shlex.join(web_export)}\n{F}\n", "accepted"),
    ("default export at qualified path", f"{F}sh\n{shlex.join(word for word in web_export if word != '--for-web')}\n{F}\n",
     MAINTENANCE + "export"),
    ("web export at another path", f"{F}sh\n{shlex.join([*web_export[:-1], '/tmp/another.json'])}\n{F}\n",
     MAINTENANCE + "export"),
    ("inline web export", f"Run `{shlex.join(web_export)}` first.\n",
     "guide shows a complete command in inline code: " + shlex.join(web_export)),
    ("neighboring restore", f"{F}sh\nhub_cli restore --artifact /tmp/backup\n{F}\n", MAINTENANCE + "restore"),
    ("continued run --rm", f"{F}sh\nhub_compose run \\\n  --rm hub true\n{F}\n", MAINTENANCE + "run --rm"),
    ("inline export", "Run `hub_cli export --file /tmp/site.yaml` first.\n",
     "guide shows a complete command in inline code: hub_cli export --file /tmp/site.yaml"),
    ("split --rm token", f"{F}sh\nhub_compose run --\\\nrm hub true\n{F}\n", MAINTENANCE + "run --rm"),
    # Every other fence form is a format error, found before any command or inline-code check.
    ("quoted backtick sh fence", f"> {F}sh\n> hub_cli export --file /tmp/site.yaml\n> {F}\n", OUTSIDE + f"'> {F}sh'"),
    ("quoted tilde sh fence", "> ~~~sh\n> hub_cli export --file /tmp/site.yaml\n> ~~~\n", OUTSIDE + "'> ~~~sh'"),
    ("quoted tilde zsh fence", "> ~~~zsh\n> hub_cli export --file /tmp/site.yaml\n> ~~~\n", OUTSIDE + "'> ~~~zsh'"),
    ("list-nested tilde sh fence",
     "100. Export the inventory.\n\n     ~~~sh\n     hub_cli export --file /tmp/site.yaml\n     ~~~\n",
     OUTSIDE + "'     ~~~sh'"),
    ("list-nested backtick sh fence",
     f"1. Export the inventory.\n\n   {F}sh\n   hub_cli export --file /tmp/site.yaml\n   {F}\n",
     OUTSIDE + f"'   {F}sh'"),
    ("top-level zsh fence", f"{F}zsh\nhub_cli export --file /tmp/site.yaml\n{F}\n", OUTSIDE + f"'{F}zsh'"),
    ("top-level tilde sh fence", "~~~sh\nhub_compose ps\n~~~\n", OUTSIDE + "'~~~sh'"),
    ("longer sh fence", f"{F}`sh\nhub_compose ps\n{F}`\n", OUTSIDE + f"'{F}`sh'"),
    ("decorated sh fence", f"{F}sh title=start\nhub_compose ps\n{F}\n", OUTSIDE + f"'{F}sh title=start'"),
    ("unlabeled fence", f"{F}\nhub_compose ps\n{F}\n", "guide closes a code fence it never opened"),
    ("unmatched opener", f"{F}sh\nhub_compose ps\n", "guide leaves a code fence open"),
)
failed = []
for name, addition, expected in CONTROLS:
    try:
        scan((guide + "\n## Control\n\n" + addition, readme, contributing))
        observed = "accepted"
    except SystemExit as error:
        observed = str(error.code)
    if observed == expected:
        print(f"control {name}: {observed}")
    else:
        # Report every control before failing, so one regression cannot hide another.
        print(f"control {name} failed: expected {expected!r}, observed {observed!r}")
        failed.append(name)
if failed:
    raise SystemExit(f"{len(failed)} of {len(CONTROLS)} controls failed: {', '.join(failed)}")
print(f"{len(CONTROLS)} controls passed")

upgrade_text = section(guide, "Upgrade")
replace_text = section(guide, "Restore")
before_backup, _, backup_line = upgrade_text.partition("\nbackup_compose -f ")
assert before_backup and backup_line
pinned_backup = "backup_compose -f " + backup_line.splitlines()[0]
stopped_backup = next(line for line in replace_text.splitlines() if line.startswith("backup_compose run "))
guide_controls = (
    ("backup before pull", upgrade_text, upgrade_text.replace(pinned_backup, "serving_compose pull hub\n" + pinned_backup)),
    ("scheduled keep", " --keep 7", ""),
    ("serving override excluded from restore", "-f deploy/compose.restore.yaml",
     "-f deploy/compose.restore.yaml -f deploy/compose.tls.yaml"),
    ("failed stop verification aborts restore",
     'RUNNING_CONTAINER=$(serving_compose ps -q --status running hub)\ntest -z "$RUNNING_CONTAINER"',
     'test -z "$(serving_compose ps -q --status running hub)"'),
    ("backup before replace", replace_text, replace_text.replace(stopped_backup, stopped_backup + " || :", 1)),
    ("backup before replace requires --replace", "--operator recovery --replace", "--operator recovery"),
    ("first upgrade backup image", 'BACKUP_IMAGE="$PORTSNPLUGS_FIRST_BACKUP_IMAGE"', 'BACKUP_IMAGE="$ROLLBACK_IMAGE"'),
    ("local build upgrade path", "For an existing volume, use [Upgrade](#upgrade)",
     "For an existing volume, use [Start](#start)"),
)
for name, before, after in guide_controls:
    assert before in guide, f"control {name} did not select a guide command"
    try:
        verify_backup_guide(guide.replace(before, after, 1))
    except AssertionError as error:
        assert str(error) == name, (name, str(error))
        print(f"control {name}: caught")
    else:
        raise AssertionError(f"control {name}: accepted the changed guide")
print(f"{len(guide_controls)} backup and restore guide controls passed")

for heading in (
    "Loopback demo", "Staff Unix socket on Linux", "Trusted HTTPS fallback", "Export inventory",
    "Seed and edit inventory", "Live site and snapshot import", "Recover access and readers",
):
    assert f"\n## {heading}\n" not in guide, f"Removed guide section {heading} is present"
def verify_documentation_gap(text):
    gap = section(text, "Not yet documented").lower()
    assert re.search(r"\bseed\s+from\s+a\s+file\b", gap)
    assert re.search(r"\blive-site\s+snapshot\s+import\b", gap)
    assert not re.search(r"\b(?:account|login)\s+recovery\b|\brecover(?:ing)?\s+(?:legacy\s+)?accounts?\b", gap), (
        "account recovery is documented"
    )


verify_documentation_gap(guide)
try:
    verify_documentation_gap(guide.replace("## Not yet documented\n", "## Not yet documented\n\nLegacy account\nrecovery.\n"))
except AssertionError as error:
    assert str(error) == "account recovery is documented"
    print("control stale account recovery gap: caught")
else:
    raise AssertionError("stale account recovery gap was accepted")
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

# The guide is generic: no platform-specific install text and no owner checks.
for path in ("docs/DEPLOYMENT.md", "README.md", "CONTRIBUTING.md", "docs/ENGINEERING.md", "fixtures/README.md"):
    assert re.search("truenas", Path(path).read_text(), re.I) is None, f"{path} mentions TrueNAS"
assert "\n## Owner qualification\n" not in guide, "Removed guide section Owner qualification is present"
print("Verified Start, the setup-code command, the CLI fallback, CLI forms, removed sections, links, packaged and source tables, and no platform or owner-check text")
PY
python3 deploy/tests/guide-commands.py
echo '1 check passed: operator guide'
