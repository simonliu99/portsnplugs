"""Run the deployment guide's serving, SNMPv3 key, backup, upgrade and restore commands for a site with TLS.

Every block comes from docs/DEPLOYMENT.md and runs in a scratch directory. `docker` is a double that records each
call with the content of its Compose files. `sudo` records its use. `install` and `chown` record the owner and keep
the caller's.
"""

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

GUIDE = Path("docs/DEPLOYMENT.md")
BASE, TLS, V3 = "deploy/compose.yaml", "deploy/compose.tls.yaml", "deploy/compose.snmpv3.yaml"
KEY_TARGET, TLS_TARGETS = "/run/portsnplugs/snmpv3", ("/data/tls/cert.pem", "/data/tls/key.pem")
RECORD = f"""#!{sys.executable} -IS
import json, os, re, sys
name, words = os.path.basename(sys.argv[0]), sys.argv[1:]
"""
DOUBLES = {
    "docker": RECORD + """
files = [words[index + 1] for index, word in enumerate(words) if word == "-f"]
record = {"words": words, "files": files, "content": "".join(open(path).read() for path in files)}
with open(os.environ["GUIDE_LOG"], "a") as log:
    log.write(json.dumps(record) + "\\n")
image = "sha256:" + "a" * 64
if words[:1] == ["inspect"] or words[:2] == ["image", "inspect"]:
    print(image)
elif "ps" in words and "running" not in words:
    print("synthetic-container")
""",
    "owner": RECORD + """
owner = {}
if name == "install":
    kept = []
    while words:
        word = words.pop(0)
        if word in ("-o", "-g"):
            owner[word] = words.pop(0)
        else:
            kept.append(word)
    command, path = ["/usr/bin/install", *kept], kept[-1]
else:
    owner["-o"], owner["-g"] = words[0].split(":")
    command, path = ["/usr/bin/true"], words[1]
with open(os.environ["GUIDE_OWNERS"], "a") as log:
    log.write(json.dumps([path, owner["-o"], owner["-g"]]) + "\\n")
os.execv(command[0], command)
""",
    "sudo": """#!/bin/sh
printf "%s\\n" "$1" >> "$GUIDE_SUDO"
if [ "${GUIDE_REFUSE_SUDO:-}" = 1 ]; then
    echo 'Unexpected sudo call' >&2
    exit 91
fi
exec "$@"
""",
}


def blocks(guide: str, heading: str) -> list[str]:
    level = heading.split(" ", 1)[0]
    start = f"\n{heading}\n"
    assert guide.count(start) == 1, f"The guide needs one section {heading!r}"
    section = re.split(rf"\n#{{1,{len(level)}}} ", guide.split(start)[1], maxsplit=1)[0]
    return re.findall(r"^```sh\n(.*?)^```$", section, re.M | re.S)


class Run:
    def __init__(self, guide: str, root: Path) -> None:
        self.guide, self.root = guide, root
        self.log, self.owners, self.sudo = root / "docker.jsonl", root / "owners.jsonl", root / "sudo.log"
        self.key = root / "srv/portsnplugs-keys/snmpv3/key"
        self.copy = root / "srv/portsnplugs-key-copy/snmpv3-key"
        tools = root / "bin"
        tools.mkdir()
        (root / "srv").mkdir()
        for name, source in {**DOUBLES, "install": DOUBLES["owner"], "chown": DOUBLES["owner"]}.items():
            (tools / name).write_text(source)
            (tools / name).chmod(0o755)
        self.env = {
            "PATH": f"{tools}:{os.environ['PATH']}", "HOME": str(root), "TMPDIR": str(root),
            "GUIDE_LOG": str(self.log), "GUIDE_OWNERS": str(self.owners), "GUIDE_SUDO": str(self.sudo),
        }

    def shell(
        self, *parts: str, shell: str = "bash", options: str = "set -eu", privileged: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        self.log.write_text("")
        self.owners.write_text("")
        self.sudo.write_text("")
        script = "\n".join((options, *parts)).replace("/srv/", f"{self.root}/srv/")
        env = self.env if privileged else {**self.env, "GUIDE_REFUSE_SUDO": "1"}
        return subprocess.run([shell, "-c", script], env=env, capture_output=True, text=True, timeout=60)

    def calls(self) -> list[dict[str, list[str]]]:
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def files(self) -> dict[str, bytes]:
        return {str(path): path.read_bytes() for path in sorted((self.root / "srv").rglob("*")) if path.is_file()}


def mounts(call: dict[str, list[str]]) -> tuple[bool, bool]:
    return all(target in call["content"] for target in TLS_TARGETS), KEY_TARGET in call["content"]


def verify_stand_in(run: Run) -> None:
    marker = run.root / "marker"
    command = f'sudo touch "{marker}"'
    refused = run.shell(command, privileged=False)
    assert refused.returncode == 91 and run.sudo.read_text() == "touch\n" and not marker.exists(), (
        "A forbidden sudo call must be logged and stop in the stand-in"
    )
    allowed = run.shell(command)
    assert allowed.returncode == 0 and marker.exists(), "An allowed sudo call must run"


def verify_key_changes(
    run: Run, site: tuple[str, ...], folder: str, create: str, copy: str, aside: str, put_back: str, remove: str,
    replaced: str,
) -> None:
    first_name = "KEY_COPY=/srv/portsnplugs-key-copy/snmpv3-key"
    second_name, absent_name = f"{first_name}-2", f"{first_name}-absent"
    live_name = "KEY_COPY=/srv/portsnplugs-keys/snmpv3/key"
    assert first_name in copy, "The copy commands must set the copy file"
    first, second = run.key.read_text(), "5b" * 32 + "\n"
    other = run.copy.with_name("snmpv3-key-2")
    other.write_text(second)
    run.copy.chmod(0o600)

    def refuse(claim: str, *parts: str, privileged: bool = True) -> None:
        for shell in ("bash", "sh"):
            before = run.files()
            result = run.shell(*parts, shell=shell, options="", privileged=privileged)
            assert result.returncode != 0 and run.files() == before, claim
            assert not run.calls(), f"{claim}: a refused command must not reach Docker"
            assert privileged or not run.sudo.read_text(), f"{claim}: nothing privileged may run"
            shown = result.stdout + result.stderr + run.log.read_text()
            assert shown.strip() and not any(value.strip() in shown for value in (first, second)), (
                f"{claim}: the refusal must be reported without a key"
            )

    refuse("Copying a key must not replace an earlier copy", *site, folder, copy.replace(first_name, second_name))
    refuse("Putting a key back must not replace the current key", *site, folder, second_name, put_back)
    refuse("Removing the key needs its copy", *site, folder, absent_name, remove)
    refuse("Removing the key needs a copy with the same bytes", *site, folder, second_name, remove)
    unset_folder, unset_copy = "unset PORTSNPLUGS_SNMPV3_KEY_DIR", "unset KEY_COPY"
    for name, body in (("copy", copy), ("put back", put_back), ("remove", remove)):
        refuse(f"An unset key directory must stop {name}", *site, unset_folder, first_name, body, privileged=False)
        body = body.replace(first_name, unset_copy)
        refuse(f"An unset copy file must stop {name}", *site, folder, unset_copy, body, privileged=False)
    refuse("An unset key directory must stop move aside", *site, unset_folder, aside, privileged=False)
    for empty in ("export PORTSNPLUGS_SNMPV3_KEY_DIR=", "KEY_COPY="):
        refuse("An empty variable must stop put back", *site, folder, first_name, empty, put_back, privileged=False)
    creation = [line for line in create.splitlines() if "PORTSNPLUGS_SNMPV3_KEY_DIR" in line and line not in folder]
    assert len(creation) == 3, "The key commands use the key directory three times"
    for line in creation:
        refuse("An unset key directory must stop creation", *site, unset_folder, line, privileged=False)
    before = run.files()
    result = run.shell(*site, folder, live_name, remove, options="")
    assert result.returncode != 0 and run.files() == before, "The current key is not its own copy"

    run.key.unlink()
    refuse("A missing key must not leave a copy", *site, folder, copy.replace(first_name, absent_name))
    refuse("A missing copy must not leave a key file", *site, folder, absent_name, put_back)
    run.key.write_text(first)
    other.unlink()

    removed = run.shell(*site, folder, first_name, remove)
    assert removed.returncode == 0 and removed.stdout == "Removed\n" and not removed.stderr, "key removal"
    assert not run.key.exists(), "The current key must be gone before a new one is created"
    result = run.shell(*site, create, copy.replace(first_name, second_name), replaced)
    assert result.returncode == 0, result.stderr
    second = run.key.read_text()
    assert second != first and run.copy.read_text() == first, "key replacement keeps the old copy"
    assert other.read_text() == second, "key replacement keeps a copy of the new key"
    require_recreated(run, "The hub must be recreated with every serving file after a key is replaced")

    run.key.chmod(0o600)
    run.key.write_text("damaged\n")
    refuse("A damaged key does not match its copy", *site, folder, second_name, remove)
    refuse("Putting a key back must not replace a damaged file", *site, folder, second_name, put_back)
    for name, expected in ((second_name, second), (first_name, first)):
        moved, kept = run.key.read_bytes(), len(run.files())
        if expected == second:
            result = run.shell(*site, folder, aside)
            assert result.returncode == 0 and not run.key.exists(), "An unusable key must move aside"
            assert len(run.files()) == kept and moved in run.files().values(), "Moving a key aside must keep its bytes"
        else:
            result = run.shell(*site, folder, second_name, remove)
            assert result.returncode == 0, result.stderr
        running = run.shell(*site, "serving_compose up -d hub")
        assert running.returncode == 0 and mounts(run.calls()[-1]) == (True, False), "The hub must start without the key"
        result = run.shell(*site, folder, name, put_back)
        assert result.returncode == 0, result.stderr
        assert not result.stdout and not result.stderr, "Putting a key back must print nothing"
        assert run.key.read_text() == expected, "key put back from its copy"
        assert stat.S_IMODE(run.key.stat().st_mode) == 0o400, "mode of the key put back"
        assert json.loads(run.owners.read_text()) == [str(run.key), "10001", "10001"], "owner of the key put back"
        require_recreated(run, "The hub must be recreated with every serving file after a key is put back")
    assert (run.copy.read_text(), other.read_text()) == (first, second), "Both key copies must stay"


def require_recreated(run: Run, claim: str) -> None:
    call = run.calls()[-1]
    assert "up" in call["words"] and "--force-recreate" in call["words"] and call["files"] == [BASE, TLS, V3], claim


def verify(guide: str, root: Path) -> None:
    run = Run(guide, root)
    verify_stand_in(run)
    start_block, = [body for body in blocks(guide, "## Start") if "hub_compose()" in body]
    helper = start_block.split("hub_compose pull hub\n")[0]
    certificate, recreate = blocks(guide, "## Certificate")
    serving, = blocks(guide, "## Serving command")
    create, copy, start = blocks(guide, "#### SNMPv3 key")
    aside, put_back = blocks(guide, "#### Put the same key back")
    remove, replaced = blocks(guide, "#### Replace the key")
    backup, nightly = blocks(guide, "## Back up")
    _, upgrade = blocks(guide, "## Upgrade")
    fresh, occupied = blocks(guide, "## Restore")
    clock, = blocks(guide, "#### When an SNMPv3 read fails")
    machine, = [body for body in blocks(guide, "## Machine access") if " up " in body]
    folder = "export PORTSNPLUGS_SNMPV3_KEY_DIR=/srv/portsnplugs-keys/snmpv3\n"
    assert folder in create, "The key commands must set the key directory"

    for shell in ("bash", "sh"):
        for settings, files in (
            ("", [BASE]), (certificate, [BASE, TLS]), (folder, [BASE, V3]), (certificate + folder, [BASE, TLS, V3]),
        ):
            result = run.shell(helper, settings, serving, start, shell=shell)
            assert result.returncode == 0, result.stderr
            assert run.calls()[-1]["files"] == files, "serving command must keep every configured Compose file"

    site = (helper, certificate, serving)
    created = run.shell(*site, create, copy, start)
    assert created.returncode == 0, created.stderr
    key = run.key.read_text()
    assert re.fullmatch(r"[0-9a-f]{64}\n", key), "key format"
    assert created.stdout == "1\n" and not created.stderr, "The key commands must print only the format count"
    modes = {path: stat.S_IMODE(path.stat().st_mode) for path in (
        run.key, run.key.parent, run.key.parent.parent, run.copy, run.copy.parent)}
    assert list(modes.values()) == [0o400, 0o700, 0o700, 0o400, 0o700], "key file and directory modes"
    owners = {path: (user, group) for path, user, group in map(json.loads, run.owners.read_text().splitlines())}
    hub, admin = ("10001", "10001"), ("root", "root")
    assert [owners[str(path)] for path in modes] == [hub, hub, admin, admin, admin], "key file and directory owners"
    assert key.strip() not in run.log.read_text(), "The key reached a Docker command"

    run.key.chmod(0o600)
    again = run.shell(*site, create)
    assert again.returncode != 0 and run.key.read_text() == key, "Creating a key must not replace an existing one"
    verify_key_changes(run, site, folder, create, copy, aside, put_back, remove, replaced)

    result = run.shell(*site, folder, recreate, start, replaced, clock, machine, backup, nightly, upgrade, fresh, occupied)
    assert result.returncode == 0, result.stderr
    calls = [call for call in run.calls() if call["words"][0] == "compose"]
    maintain = [call for call in calls if "run" in call["words"]]
    serve = [call for call in calls if "run" not in call["words"]]
    verbs = [next(word for word in call["words"] if word in ("up", "restart", "stop", "ps", "pull")) for call in serve]
    assert sorted(verbs) == ["ps", "ps", "pull", "restart", "stop"] + ["up"] * 7, verbs
    assert all(mounts(call) == (True, True) for call in serve), "serving must mount the certificate and the key"
    kinds = [next(word for word in call["words"] if word in ("backup", "restore")) for call in maintain]
    assert sorted(kinds) == ["backup"] * 4 + ["restore"] * 2, kinds
    assert all(mounts(call) == (False, False) for call in maintain), "backup and restore must not mount the key"
    assert not any("portsnplugs-keys" in word for call in maintain for word in call["words"]), (
        "backup and restore must not mount the key"
    )
    print(f"Ran the guide with TLS and SNMPv3: {len(serve)} serving calls mount both, {len(maintain)} maintenance calls neither")


guide = GUIDE.read_text()
with TemporaryDirectory() as scratch:
    verify(guide, Path(scratch).resolve())

SERVING, = blocks(guide, "## Serving command")
ONE_FILE = """serving_compose() {
    if [ -n "${PORTSNPLUGS_SERVING_OVERRIDE:-}" ]; then
        hub_compose -f "$PORTSNPLUGS_SERVING_OVERRIDE" "$@"
    else
        hub_compose "$@"
    fi
}
"""
RECREATE = "serving_compose up -d --wait --pull never --force-recreate hub"
CONTROLS = (
    ("one serving file only", SERVING, ONE_FILE, "serving command must keep every configured Compose file"),
    ("backup mounts the key", "hub_compose -f deploy/compose.backup.yaml",
     f"hub_compose -f {V3} -f deploy/compose.backup.yaml", "backup and restore must not mount the key"),
    ("restore mounts the key", "hub_compose -f deploy/compose.restore.yaml",
     f"hub_compose -f {V3} -f deploy/compose.restore.yaml", "backup and restore must not mount the key"),
    ("key creation replaces a key", "set -C; ", "", "Creating a key must not replace an existing one"),
    ("a restart after a key is put back", f"{RECREATE}\n)", "serving_compose restart hub\n)",
     "The hub must be recreated with every serving file after a key is put back"),
    ("a restart after a key is replaced", f"```sh\n{RECREATE}\n```", "```sh\nserving_compose restart hub\n```",
     "The hub must be recreated with every serving file after a key is replaced"),
)
for name, before, after, expected in CONTROLS:
    assert before in guide, f"control {name} did not select a guide command"
    with TemporaryDirectory() as scratch:
        try:
            verify(guide.replace(before, after, 1), Path(scratch).resolve())
        except AssertionError as error:
            assert str(error) == expected, (name, str(error))
            print(f"control {name}: caught")
        else:
            raise SystemExit(f"control {name}: accepted the changed guide")
print(f"{len(CONTROLS)} guide command controls passed")
