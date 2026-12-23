"""Run the deployment guide's serving, SNMPv3 key, backup, upgrade and restore commands for a site with TLS.

Every block comes from docs/DEPLOYMENT.md and runs in a scratch directory. `docker` is a double that records each
call with the content of its Compose files. `sudo`, `install` and `chown` record the owner and keep the caller's.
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
    "sudo": '#!/bin/sh\nexec "$@"\n',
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
        self.log, self.owners = root / "docker.jsonl", root / "owners.jsonl"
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
            "GUIDE_LOG": str(self.log), "GUIDE_OWNERS": str(self.owners),
        }

    def shell(self, *parts: str, shell: str = "bash") -> subprocess.CompletedProcess[str]:
        self.log.write_text("")
        script = "set -eu\n" + "\n".join(parts).replace("/srv/", f"{self.root}/srv/")
        return subprocess.run([shell, "-c", script], env=self.env, capture_output=True, text=True, timeout=60)

    def calls(self) -> list[dict[str, list[str]]]:
        return [json.loads(line) for line in self.log.read_text().splitlines()]


def mounts(call: dict[str, list[str]]) -> tuple[bool, bool]:
    return all(target in call["content"] for target in TLS_TARGETS), KEY_TARGET in call["content"]


def verify(guide: str, root: Path) -> None:
    run = Run(guide, root)
    start_block, = [body for body in blocks(guide, "## Start") if "hub_compose()" in body]
    helper = start_block.split("hub_compose pull hub\n")[0]
    certificate, recreate = blocks(guide, "## Certificate")
    serving, = blocks(guide, "## Serving command")
    create, copy, start, put_back = blocks(guide, "#### SNMPv3 key")
    remove, restart = blocks(guide, "#### Replace the key")
    backup, nightly = blocks(guide, "## Back up")
    upgrade, = blocks(guide, "## Upgrade")
    fresh, occupied = blocks(guide, "## Restore")
    clock, = blocks(guide, "#### When an SNMPv3 read fails")
    machine, = [body for body in blocks(guide, "## Machine access") if " up " in body]
    folder = "export PORTSNPLUGS_SNMPV3_KEY_DIR=/srv/portsnplugs-keys/snmpv3\n"
    assert folder in create, "The key commands must set the key directory"

    # Every combination, and the shells an operator may use. A site with only TLS keeps its earlier files.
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

    # The double has no root access, so make the file writable. Only the command's own check can refuse.
    run.key.chmod(0o600)
    again = run.shell(*site, create)
    assert again.returncode != 0 and run.key.read_text() == key, "Creating a key must not replace an existing one"
    run.key.unlink()
    result = run.shell(*site, folder, "KEY_COPY_DIR=/srv/portsnplugs-key-copy", put_back)
    assert result.returncode == 0, result.stderr
    assert run.key.read_text() == key and stat.S_IMODE(run.key.stat().st_mode) == 0o400, "key put back from the copy"
    result = run.shell(*site, folder, remove, create, restart)
    assert result.returncode == 0, result.stderr
    assert run.key.read_text() != key and run.copy.read_text() == key, "key replacement keeps the old copy"

    # The rest of the guide on a site that uses both TLS and SNMPv3.
    result = run.shell(*site, folder, recreate, start, restart, clock, machine, backup, nightly, upgrade, fresh, occupied)
    assert result.returncode == 0, result.stderr
    calls = [call for call in run.calls() if call["words"][0] == "compose"]
    maintain = [call for call in calls if "run" in call["words"]]
    serve = [call for call in calls if "run" not in call["words"]]
    verbs = [next(word for word in call["words"] if word in ("up", "restart", "stop", "ps", "pull")) for call in serve]
    assert sorted(verbs) == ["ps", "ps", "pull", "restart", "restart", "stop"] + ["up"] * 6, verbs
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
CONTROLS = (
    ("one serving file only", SERVING, ONE_FILE, "serving command must keep every configured Compose file"),
    ("backup mounts the key", "hub_compose -f deploy/compose.backup.yaml",
     f"hub_compose -f {V3} -f deploy/compose.backup.yaml", "backup and restore must not mount the key"),
    ("restore mounts the key", "hub_compose -f deploy/compose.restore.yaml",
     f"hub_compose -f {V3} -f deploy/compose.restore.yaml", "backup and restore must not mount the key"),
    ("key creation replaces a key", "set -C; ", "", "Creating a key must not replace an existing one"),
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
