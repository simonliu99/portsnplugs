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


# Command examples are complete shell commands in fences labeled sh (docs/ENGINEERING.md). Inline code holds
# identifiers, arguments, paths, expressions and example values.
FENCE_OPEN = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
SUPPORTED = {"sh"}
SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.S)
COMMANDS = {
    "age", "bash", "cat", "cd", "chmod", "chown", "cp", "curl", "docker", "env", "export", "gh", "git", "hub_cli",
    "hub_compose", "mkdir", "mv", "node", "npm", "npx", "openssl", "pip", "podman", "python", "python3", "rm", "scp",
    "sh", "source", "sqlite3", "ssh", "sudo", "tar", "wget", "zsh",
}


def fences(text):
    """Return the document's fenced blocks as (label, body) and its text outside them."""
    blocks, outside, fence, label, body = [], [], None, "", []
    for line in text.splitlines(keepends=True):
        bare = line.rstrip("\n")
        if fence is None:
            opening = FENCE_OPEN.fullmatch(bare)
            if opening:
                fence, label, body = opening[1], (opening[2].split() or [""])[0], []
            else:
                outside.append(line)
        elif re.fullmatch(rf" {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}[ \t]*", bare):
            blocks.append((label, "".join(body)))
            fence = None
        else:
            body.append(line)
    if fence is not None:
        raise SystemExit(f"guide leaves a code fence open: {fence}{label}")
    return blocks, "".join(outside)


def inline_command(span):
    """Return whether an inline code span is a complete shell command."""
    words = tokens(span)
    while words and re.fullmatch(r"\$|[A-Za-z_][A-Za-z0-9_]*=.*", words[0]):
        words = words[1:]
    return len(words) > 1 and words[0] in COMMANDS


def examples(text):
    """Yield each command in an sh fence, a backslash-newline removed as the shell removes it."""
    blocks, outside = fences(text)
    for label, body in blocks:
        if label not in SUPPORTED:
            raise SystemExit(f"guide uses an unsupported code fence label: {label or '(none)'}")
        for line in body.replace("\\\n", "").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                yield line.strip()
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
start_block, = [body for language, body in fences(start)[0] if language == "sh" and "hub_compose" in body]
assert [tokens(line) for line in start_block.splitlines()] == [
    ["PROJECT=portsnplugs"],
    ["hub_compose()", "{", "docker", "compose", "-p", "$PROJECT", "-f", "deploy/compose.yaml", "$@;", "}"],
    ["hub_compose", "pull", "hub"],
    ["hub_compose", "up", "-d", "--wait"],
], "Start must define hub_compose, then run hub_compose pull hub immediately before hub_compose up -d --wait"

# Every command naming the hub CLI is the generic helper or the account command; nothing else is documented.
helper = ["hub_compose", "exec", "hub", "python", "-m", "hub.cli", "--site", site]
FORBIDDEN = {"export", "seed", "backup", "restore", "re-enable", "commission", "import-snapshot"}


def scan(documents):
    """Check every command example; return how many were inspected and which hub CLI forms appeared."""
    inspected = 0
    seen = set()
    for document in documents:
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
    return inspected, seen


inspected, seen = scan((guide, readme, contributing))
assert seen == {"helper", "account", "truenas"}, f"Documented CLI forms not inspected: {seen}"
print(f"Inspected {inspected} command examples; the hub CLI appears only as the generic helper and account commands")

# Synthetic controls: the scanner reads each added section as Markdown text only.
F = "`" * 3
MAINTENANCE = "guide documents an unqualified maintenance command: "
CONTROLS = (
    ("continued account command", f"{F}sh\nhub_cli accounts create admin \\\n  --role viewer --operator setup\n{F}\n",
     "accepted"),
    ("fenced export", f"{F}sh\nhub_cli export --file /tmp/site.yaml\n{F}\n", MAINTENANCE + "export"),
    ("continued run --rm", f"{F}sh\nhub_compose run \\\n  --rm hub true\n{F}\n", MAINTENANCE + "run --rm"),
    ("inline export", "Run `hub_cli export --file /tmp/site.yaml` first.\n",
     "guide shows a complete command in inline code: hub_cli export --file /tmp/site.yaml"),
    ("split --rm token", f"{F}sh\nhub_compose run --\\\nrm hub true\n{F}\n", MAINTENANCE + "run --rm"),
    ("zsh fence", f"{F}zsh\nhub_cli export --file /tmp/site.yaml\n{F}\n",
     "guide uses an unsupported code fence label: zsh"),
    ("tilde zsh fence", "~~~zsh\nhub_cli export --file /tmp/site.yaml\n~~~\n",
     "guide uses an unsupported code fence label: zsh"),
)
for name, addition, expected in CONTROLS:
    try:
        scan((guide + "\n## Control\n\n" + addition, readme, contributing))
        observed = "accepted"
    except SystemExit as error:
        observed = str(error.code)
    if observed != expected:
        raise SystemExit(f"{name} control: expected {expected!r}, observed {observed!r}")
    print(f"control {name}: {observed}")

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
block, = [body for language, body in fences(ok3)[0] if language == "sh"]
assert block == (
    ': "${NAS_IP:?Set NAS_IP to the NAS address}"\n'
    "curl -sk -o /dev/null -w '%{http_code}\\n' \"https://$NAS_IP:8443/readyz\"\n"
), block
print("Verified Start, CLI forms, removed sections, links, packaged and source tables, and OK1 to OK3")
PY
echo '1 check passed: operator guide'
