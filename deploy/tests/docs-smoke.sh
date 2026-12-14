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


# Command examples are complete shell commands in standalone top-level sh fences (docs/ENGINEERING.md). Inline code
# holds identifiers, arguments, paths, expressions and example values. Markdown is not parsed: any run of three or
# more backticks or tildes must be exactly one of the two delimiter lines at column one.
RUN = re.compile(r"`{3,}|~{3,}")
OPEN, CLOSE = "```sh", "```"
SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.S)
COMMANDS = {
    "age", "bash", "cat", "cd", "chmod", "chown", "cp", "curl", "docker", "env", "export", "gh", "git", "hub_cli",
    "hub_compose", "mkdir", "mv", "node", "npm", "npx", "openssl", "pip", "podman", "python", "python3", "rm", "scp",
    "sh", "source", "sqlite3", "ssh", "sudo", "tar", "wget", "zsh",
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

# First account: the guide's setup-code pipeline and the CLI fallback.
first = section(guide, "Create the first account")
setup_blocks = [[tokens(line) for line in body.splitlines()] for body in fences(first)[0] if "Setup code" in body]
assert setup_blocks == [[[
    "hub_compose", "logs", "--no-log-prefix", "hub", "|", "grep", "^Setup code: ", "|", "tail", "-n", "1",
]]], "Create the first account must read the newest code with: hub_compose logs --no-log-prefix hub | grep '^Setup code: ' | tail -n 1"
assert ("An account created with the CLI before web setup closes the Setup page. "
        "After web setup, the CLI still adds accounts.") in " ".join(first.split()), "Missing the CLI fallback sentence"

# Verify the exact web export commands alongside the existing CLI forms.
helper = ["hub_compose", "exec", "hub", "python", "-m", "hub.cli", "--site", site]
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
    ["hub_compose", "cp", "hub:$WEB_EXPORT_STAGE/inventory.json", "$WEB_EXPORT_DIR/inventory.json"],
    ["hub_compose", "exec", "-T", "hub", "rm", "--", "$WEB_EXPORT_STAGE/inventory.json"],
    ["hub_compose", "exec", "-T", "hub", "rmdir", "--", "$WEB_EXPORT_STAGE"],
    ["printf", r"%s\n", "$WEB_EXPORT_DIR/inventory.json"],
    [")"],
], "Documented web export staging, export, copy and cleanup must match the staged container case"
FORBIDDEN = {"export", "seed", "backup", "restore", "re-enable", "commission", "import-snapshot"}


def scan(documents):
    """Check every command example; return how many were inspected and which hub CLI forms appeared."""
    inspected = 0
    seen = set()
    for example in examples(documents):
        inspected += 1
        words = tokens(example)
        if words == web_export:
            seen.add("web export")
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
    return inspected, seen


inspected, seen = scan((guide, readme, contributing))
assert seen == {"helper", "account", "web export"}, f"Documented CLI forms not inspected: {seen}"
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

for heading in (
    "Loopback demo", "Staff Unix socket on Linux", "Trusted HTTPS fallback", "Export inventory",
    "Seed and edit inventory", "Live site and snapshot import", "Back up and restore", "Recover access and readers",
):
    assert f"\n## {heading}\n" not in guide, f"Removed guide section {heading} is present"
assert ("Seed from a file, backup, restore, account recovery and live-site snapshot import commands "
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

# The guide is generic: no platform-specific install text and no owner checks.
for path in ("docs/DEPLOYMENT.md", "README.md", "CONTRIBUTING.md", "docs/ENGINEERING.md", "fixtures/README.md"):
    assert re.search("truenas", Path(path).read_text(), re.I) is None, f"{path} mentions TrueNAS"
assert "\n## Owner qualification\n" not in guide, "Removed guide section Owner qualification is present"
print("Verified Start, the setup-code command, the CLI fallback, CLI forms, removed sections, links, packaged and source tables, and no platform or owner-check text")
PY
echo '1 check passed: operator guide'
