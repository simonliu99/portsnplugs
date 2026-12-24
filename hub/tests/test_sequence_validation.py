import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest

from scripts import check_published_source, release_check
from scripts import sequence_evidence as evidence

ROOT = Path(__file__).resolve().parents[2]
SHA, TREE = "1" * 40, "2" * 40
SOURCE_MANIFESTS = {
    "release-sources.json": '{"schema":1,"artifacts":{},"rows":{"PyPI example==1":{}}}',
    "release-sources-debian.json": '{"schema":1,"artifacts":{},"rows":{"Debian example=1":{}}}',
}


def executable(file: Path, body: str) -> None:
    file.write_text(body)
    file.chmod(0o755)


def run(*args: str, cwd: Path = ROOT, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=45)


@pytest.fixture
def sequence(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    checkout = tmp_path / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    for name in ("sequence", "sequence-cases.sh", "check-steps.sh"):
        shutil.copy(ROOT / "scripts" / name, checkout / "scripts" / name)

    legacy = tmp_path / "Code/agent-workflow/scripts/run-queue"
    legacy.parent.mkdir(parents=True)
    shim = tmp_path / "worker shim"
    shim_program = tmp_path / "sequence-shim.py"
    executable(shim, '#!/bin/sh\nexec "$SEQUENCE_TEST_PYTHON" "$SEQUENCE_TEST_SHIM" "$@"\n')
    shim_program.write_text("""
import json
import sys
from pathlib import Path

with (Path.home() / "calls").open("a") as log:
    print(json.dumps(sys.argv[1:]), file=log)
if sys.argv[1] == "step":
    Path(sys.argv[4]).write_text("Source gitlinks 0\\n" if sys.argv[2] == "checkout" else "")
""")
    shutil.copy(shim, legacy)

    env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "RUN_QUEUE_"))}
    env.update(HOME=str(tmp_path), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               RUN_QUEUE_BIN=str(shim), RUN_QUEUE_OUT=str(tmp_path / "out"), SEQUENCE_TEST_PYTHON=sys.executable,
               SEQUENCE_TEST_SHIM=str(shim_program))
    (tmp_path / "out").mkdir()
    for args in (
        ("init", "--quiet", "--template="),
        ("add", "scripts"),
        ("-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
         "commit", "--quiet", "--no-gpg-sign", "-m", "Snapshot runner"),
    ):
        result = run("git", *args, cwd=checkout, env=env)
        assert result.returncode == 0, result.stderr
    tree = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env)
    assert tree.returncode == 0
    env["RUN_QUEUE_TREE"] = tree.stdout.strip()
    return checkout, env


def test_worker_shim_wins(sequence: tuple[Path, dict[str, str]], tmp_path: Path) -> None:
    checkout, env = sequence
    legacy = tmp_path / "Code/agent-workflow/scripts/run-queue"
    executable(
        legacy, '#!/bin/sh\nprintf "%s\\n" "$1" >> "$HOME/legacy-calls"\nexec "$RUN_QUEUE_BIN" "$@"\n',
    )
    if base := os.getenv("PORTSNPLUGS_SEQUENCE_BASELINE"):
        baseline = subprocess.check_output(["git", "show", f"{base}:scripts/sequence"], cwd=ROOT, timeout=10)
        (checkout / "scripts/sequence").write_bytes(baseline)
        for args in (
            ("add", "scripts/sequence"),
            ("-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
             "commit", "--quiet", "--no-gpg-sign", "-m", "Use baseline sequence"),
        ):
            result = run("git", *args, cwd=checkout, env=env)
            assert result.returncode == 0, result.stderr
        env["RUN_QUEUE_TREE"] = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env).stdout.strip()
    result = run("scripts/sequence", "--run", str(tmp_path / "test-run"), "--case", "source-check", cwd=checkout, env=env)
    assert (tmp_path / "test-run/checkout.log").read_text() == "Source gitlinks 0\n"
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (tmp_path / "legacy-calls").exists(), "the worker shim was bypassed in favor of the Mac wrapper"


@pytest.mark.parametrize("assertion", ["plan", "platform"])
def test_registered_selector(sequence: tuple[Path, dict[str, str]], tmp_path: Path, assertion: str) -> None:
    checkout, env = sequence
    result = run("scripts/sequence", "--case", "image-metadata", cwd=checkout, env=env)
    calls_file = tmp_path / "calls"
    assert calls_file.is_file(), "the worker shim was bypassed"
    calls = [json.loads(line) for line in calls_file.read_text().splitlines()]
    assert calls[0] == ["inside"]
    assert result.returncode == 0, result.stderr
    revision = run("git", "rev-parse", "HEAD", cwd=checkout, env=env).stdout.strip()
    summary = (tmp_path / "out/sequence/summary.txt").read_text().splitlines()
    assert summary[0] == f"revision {revision} tree {env['RUN_QUEUE_TREE']}"
    if assertion == "plan":
        assert calls[1] == ["plan", "checkout", "image", "image-metadata"]
        assert [call[:3] for call in calls[2:]] == [
            ["step", "checkout", "--log"], ["step", "image", "--log"], ["step", "image-metadata", "--log"],
        ]
        assert summary[-2:] == ["steps: 3/3 completed", "result: ok"]
    else:
        build = calls[3]
        assert "--platform" in build, "staged image used the default build platform"
        flag = build.index("--platform")
        assert build[flag - 2:flag + 2] == ["docker", "build", "--platform", "linux/arm64"]


@pytest.mark.parametrize("condition", ["invalid-binary", "wrong-tree", "dirty", "invalid-case"])
def test_runner_refuses_before_dispatch(
    sequence: tuple[Path, dict[str, str]], tmp_path: Path, condition: str,
) -> None:
    checkout, env = sequence
    case = "source-check"
    if condition == "invalid-binary":
        env["RUN_QUEUE_BIN"] = "relative"
    elif condition == "wrong-tree":
        env["RUN_QUEUE_TREE"] = "0" * 40
    elif condition == "dirty":
        (checkout / "unexpected").touch()
    else:
        case = "full"
    result = run("scripts/sequence", "--case", case, cwd=checkout, env=env)
    assert result.returncode == 2, result.stdout + result.stderr
    assert not (tmp_path / "out/sequence").exists()
    calls = tmp_path / "calls"
    assert not calls.exists() or calls.read_text() == '["inside"]\n'


def test_mac_fallback_preserves_explicit_run(
    sequence: tuple[Path, dict[str, str]], tmp_path: Path,
) -> None:
    checkout, env = sequence
    del env["RUN_QUEUE_BIN"]
    launcher = tmp_path / "bin"
    launcher.mkdir()
    executable(launcher / "uname", "#!/bin/sh\nprintf '%s\\n' Darwin\n")
    env["PATH"] = f"{launcher}:{env['PATH']}"
    run_dir = tmp_path / "explicit"
    result = run("scripts/sequence", "--run", str(run_dir), "--case", "source-check", cwd=checkout, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (run_dir / "checkout.log").read_text() == "Source gitlinks 0\n"
    assert not (tmp_path / "out/sequence").exists()


def test_registered_promotion_failure_keeps_phase_evidence_outside_archive(
    sequence: tuple[Path, dict[str, str]], tmp_path: Path,
) -> None:
    checkout, env = sequence
    promotion = checkout / "deploy/tests/image-promotion.sh"
    promotion.parent.mkdir(parents=True)
    shutil.copy(ROOT / "deploy/tests/image-promotion.sh", promotion)
    shutil.copy(ROOT / "scripts/sequence-python", checkout / "scripts/sequence-python")
    result = run("git", "add", "deploy", "scripts/sequence-python", cwd=checkout, env=env)
    assert result.returncode == 0, result.stderr
    result = run(
        "git", "-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
        "commit", "--quiet", "--no-gpg-sign", "-m", "Add promotion script", cwd=checkout, env=env,
    )
    assert result.returncode == 0, result.stderr
    env["RUN_QUEUE_TREE"] = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env).stdout.strip()
    shim = Path(env["SEQUENCE_TEST_SHIM"])
    with shim.open("a") as script:
        script.write(
            '\nif sys.argv[1] == "step" and sys.argv[2] in {"host-python", "image-promotion"}:\n'
            '    import subprocess\n'
            '    with Path(sys.argv[4]).open("w") as phase_log:\n'
            '        sys.exit(subprocess.call(sys.argv[6:], stdout=phase_log, stderr=phase_log))\n'
        )
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    executable(bin_dir / "docker", """#!/bin/sh
case "$*" in
    'run --detach '*) ;;
    'port '*) printf '127.0.0.1:49152\\n' ;;
    'image inspect '*) printf 'arm64\\n' ;;
    'image save --platform linux/arm64 --output '*)
        printf '%s\\n' "$6" > "$HOME/archive-path"
        printf 'synthetic staged archive\\n' > "$6" ;;
    'container inspect '*|'rm --force --volumes '*|'container ls '*) ;;
    *) exit 78 ;;
esac
""")
    executable(bin_dir / "python3", """#!/bin/sh
if [ "$1" = "-I" ]; then
    printf '%s\\n' 'cpython 3.13.0'
    exit 0
fi
case "$2" in
    http://127.0.0.1:49152/v2/) exit 0 ;;
    */image-promotion-stage.tar)
        test -s "$2" || exit 79
        printf 'controlled promotion consumer refusal\\n' >&2
        exit 86 ;;
    *) exit 80 ;;
esac
""")
    (bin_dir / "python3.13").symlink_to("python3")
    result = run("scripts/sequence", "--case", "image-promotion", cwd=checkout, env=env)
    run_dir = tmp_path / "out/sequence"
    assert "controlled promotion consumer refusal" in (run_dir / "image-promotion.log").read_text()
    assert result.returncode == 1, result.stdout + result.stderr
    summary = (run_dir / "summary.txt").read_text().splitlines()
    assert any(line.startswith("image-promotion exit=86 ") for line in summary)
    assert summary[-1] == "result: failed"
    assert (run_dir / "image-promotion.time").read_text().startswith("real ")
    archive = Path((tmp_path / "archive-path").read_text().strip()).resolve()
    assert not archive.is_relative_to(tmp_path / "out")
    assert not archive.exists()
    assert not tuple((tmp_path / "out").rglob("*.tar"))


@pytest.mark.parametrize("refused", [False, True], ids=["passed", "refused"])
def test_published_sources_returns_only_the_manifests_of_a_passing_run(
    sequence: tuple[Path, dict[str, str]], tmp_path: Path, refused: bool,
) -> None:
    checkout, env = sequence
    shutil.copy(ROOT / "scripts/sequence-python", checkout / "scripts/sequence-python")
    (checkout / "scripts/check_published_source.py").write_text(f"""
import sys
from pathlib import Path
run = Path(sys.argv[2])
run.mkdir()
if {refused}:
    (run / "archive").write_text("downloaded")
    sys.exit("refused: example has no source")
for name, text in {SOURCE_MANIFESTS}.items():
    (run / name).write_text(text)
print("3 shipped components: 2 ordinary, 1 listed")
""")
    for args in (
        ("add", "scripts"),
        ("-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
         "commit", "--quiet", "--no-gpg-sign", "-m", "Add source check"),
    ):
        result = run("git", *args, cwd=checkout, env=env)
        assert result.returncode == 0, result.stderr
    env["RUN_QUEUE_TREE"] = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env).stdout.strip()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3.13").symlink_to(sys.executable)
    env.update(PATH=f"{bin_dir}:{env['PATH']}", PYTHONDONTWRITEBYTECODE="1")
    with Path(env["SEQUENCE_TEST_SHIM"]).open("a") as shim:
        shim.write(
            '\nif sys.argv[1] == "step" and sys.argv[2] in {"host-python", "published-sources"}:\n'
            '    import subprocess\n'
            '    with Path(sys.argv[4]).open("w") as phase_log:\n'
            '        sys.exit(subprocess.call(sys.argv[6:], stdout=phase_log, stderr=phase_log))\n'
        )
    result = run("scripts/sequence", "--case", "published-sources", cwd=checkout, env=env)
    run_dir = tmp_path / "out/sequence"
    assert result.returncode == int(refused), result.stdout + result.stderr
    calls = [json.loads(line) for line in (tmp_path / "calls").read_text().splitlines()]
    limit = int(calls[-1][calls[-1].index("-e") + 2])
    assert calls[-1][1] == "published-sources" and limit > check_published_source.RUN_SECONDS
    log = (run_dir / "published-sources.log").read_text()
    returned = sorted(path.name for path in (tmp_path / "out").rglob("*") if path.suffix in ("", ".json") and path.is_file())
    assert not list(tmp_path.glob("portsnplugs-sequence.*"))
    if refused:
        assert log == "refused: example has no source\n" and returned == []
    else:
        assert returned == sorted(evidence.SOURCE_FILES)
        tree = env["RUN_QUEUE_TREE"]
        revision = run("git", "rev-parse", "HEAD", cwd=checkout, env=env).stdout.strip()
        evidence.check_run(run_dir, revision, tree, evidence.sequence_phases("published-sources"))


def test_step_limit_keeps_python_output(sequence: tuple[Path, dict[str, str]], tmp_path: Path) -> None:
    checkout, env = sequence
    env.pop("PYTHONUNBUFFERED", None)
    script = checkout / "deploy/tests/image-workflow.py"
    script.parent.mkdir(parents=True)
    shutil.copy(ROOT / "scripts/sequence-python", checkout / "scripts/sequence-python")
    script.write_text(
        "import signal\nprint('PASS first check')\n"
        "signal.setitimer(signal.ITIMER_REAL, 0.01)\nsignal.pause()\n"
    )
    for args in (
        ("add", "deploy", "scripts"),
        ("-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
         "commit", "--quiet", "--no-gpg-sign", "-m", "Add limited step"),
    ):
        result = run("git", *args, cwd=checkout, env=env)
        assert result.returncode == 0, result.stderr
    env["RUN_QUEUE_TREE"] = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env).stdout.strip()
    with Path(env["SEQUENCE_TEST_SHIM"]).open("a") as shim:
        shim.write(
            '\nif sys.argv[1] == "step" and sys.argv[2] == "python-env":\n'
            '    (Path(sys.argv[-1]) / "bin").mkdir(parents=True)\n'
            '    (Path(sys.argv[-1]) / "bin/python").symlink_to(sys.executable)\n'
            'if sys.argv[1] == "step" and sys.argv[2] in {"host-python", "image-workflow"}:\n'
            '    import os\n'
            '    phase_log = os.open(sys.argv[4], os.O_WRONLY | os.O_TRUNC)\n'
            '    os.dup2(phase_log, 1)\n'
            '    os.dup2(phase_log, 2)\n'
            '    os.execvp(sys.argv[6], sys.argv[6:])\n'
        )
    result = run("scripts/sequence", "--case", "image-workflow", cwd=checkout, env=env)
    run_dir = tmp_path / "out/sequence"
    summary = (run_dir / "summary.txt").read_text()
    assert "\nimage-workflow exit=142 " in summary, summary + result.stderr
    assert (run_dir / "image-workflow.log").read_text() == "PASS first check\n"
    assert re.search(r"^image-workflow exit=142 wall=[0-9]+s last=PASS first check$", summary, re.M), summary


@pytest.mark.parametrize(("version", "expected", "distro"), [
    pytest.param("1.47", "incompatible", "canonical", id="1.47-incompatible"),
    pytest.param("1.48", "available", "fallback", id="1.48-available"),
    pytest.param("", "unverified", "missing", id="-unverified"),
    pytest.param("1.48", "available", "malformed", id="malformed"),
])
def test_probe_checks_api_without_mutating_docker(
    tmp_path: Path, version: str, expected: str, distro: str,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("awk", "mkdir", "perl"):
        actual = shutil.which(tool)
        assert actual is not None, f"probe fixture needs {tool}"
        (bin_dir / tool).symlink_to(actual)

    head = shutil.which("head")
    assert head is not None
    executable(bin_dir / "head", """#!/bin/sh
case "$3" in
    /etc/os-release) file=etc-os-release ;;
    /usr/lib/os-release) file=usr-lib-os-release ;;
    *) exit 78 ;;
esac
exec "$PROBE_HEAD" "$1" "$2" "$file"
""")
    executable(bin_dir / "uname", """#!/bin/sh
case "$1" in
    -s) echo Linux ;;
    -m) echo aarch64 ;;
    *) exit 78 ;;
esac
""")
    executable(bin_dir / "node", """#!/bin/sh
case "$1" in
    --version) echo v22.0.0 ;;
    -p)
        exec "$PROBE_PYTHON" -c '
import json
from pathlib import Path

lock = json.loads(Path("web/package-lock.json").read_text())
print(lock["packages"]["node_modules/playwright-core"]["version"])
' ;;
    *) exit 78 ;;
esac
""")
    forbidden = tmp_path / "forbidden"
    executable(bin_dir / "docker", f"""#!/bin/sh
case "$*" in
    --version) echo 'Docker version 28.0.0' ;;
    'compose version --short') echo '2.24.4' ;;
    'buildx version') echo 'buildx 0.20.0' ;;
    'buildx inspect') echo '  Platforms: linux/arm64, linux/amd64' ;;
    'version --format '*)
        test -n '{version}' && printf '%s\\n' '1.48 {version} linux arm64' ;;
    *) printf '%s\\n' "$*" >> '{forbidden}'; exit 77 ;;
esac
""")
    if distro == "canonical":
        (tmp_path / "etc-os-release").write_text('ID="fixture"\nVERSION_ID=12.4\nNAME="Do not report this"\n')
    elif distro == "fallback":
        (tmp_path / "usr-lib-os-release").write_text("ID=fixture\nVERSION_ID='12.4'\n")
    elif distro == "malformed":
        (tmp_path / "etc-os-release").write_text('ID="bad id"\nVERSION_ID="12.4\n')
        (tmp_path / "usr-lib-os-release").write_text("ID=other\nVERSION_ID=99\n")

    web = tmp_path / "web"
    web.mkdir()
    (web / "package-lock.json").write_text(json.dumps({
        "packages": {"node_modules/playwright-core": {"version": "1.72.3"}},
    }))
    pinned_playwright = "1.72.2" if distro == "malformed" else "1.72.3"
    (web / "playwright-browsers.tsv").write_text(
        f"playwright-core\t{pinned_playwright}\nchromium-headless-shell\t123.4.56.7\t1111\nfirefox\t84.2\t2222\n",
    )
    out = tmp_path / "out"
    out.mkdir()
    env = {
        "HOME": str(tmp_path), "RUN_QUEUE_OUT": str(out), "PATH": str(bin_dir),
        "PROBE_HEAD": head, "PROBE_PYTHON": sys.executable,
    }
    result = run(str(ROOT / ".switchboard/probe"), cwd=tmp_path, env=env)
    assert result.returncode == 0, result.stderr
    assert not forbidden.exists()
    report = (out / "probe/capabilities.tsv").read_text()
    assert f"docker-api\t{expected}\t" in report
    assert "builder-linux-arm64\tavailable\t" in report
    assert "builder-linux-amd64\tavailable\t" in report
    assert "runtime-linux-arm64\tunverified\t" in report
    rows = set(report.splitlines())
    assert "host\tavailable\tLinux/aarch64" in rows
    assert any(row.startswith("perl\tavailable\t") for row in rows)
    assert "browser-lock\tavailable\tPlaywright 1.72.3, Chromium headless shell and Firefox" in rows
    assert "browser-launch\tunverified\t" in rows
    assert "Do not report this" not in report
    if distro in ("canonical", "fallback"):
        distro_rows = {"linux-distro-id\tavailable\tfixture", "linux-distro-version\tavailable\t12.4"}
    else:
        distro_rows = {"linux-distro-id\tunverified\t", "linux-distro-version\tunverified\t"}
    if distro == "malformed":
        browser_rows = {"chromium-headless-shell\tunverified\t", "firefox\tunverified\t"}
    else:
        browser_rows = {
            "chromium-headless-shell\tavailable\t123.4.56.7 (build 1111)", "firefox\tavailable\t84.2 (build 2222)",
        }
    expected_rows = distro_rows | browser_rows | {"shasum\tmissing\t", "gitleaks-archive\tunverified\t"}
    names = {row.split("\t", 1)[0] for row in expected_rows}
    observed = [row for row in report.splitlines() if row.split("\t", 1)[0] in names]
    assert sorted(observed) == sorted(expected_rows), f"expected {sorted(expected_rows)}, observed {observed}"


def probe_archive_row(
    tmp_path: Path, cached: bytes | None, cache: str = ".cache", python: str = sys.executable,
) -> str:
    archive_bytes = b"synthetic scanner archive"
    checkout = tmp_path / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    source, pins = re.subn(
        r'(": ")[0-9a-f]{64}(",\n)', rf"\g<1>{hashlib.sha256(archive_bytes).hexdigest()}\g<2>",
        (ROOT / "scripts/release_check.py").read_text(),
    )
    assert pins == len(release_check.ARCHIVE_PINS)
    (checkout / "scripts/release_check.py").write_text(source)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable(bin_dir / "python3.13", '#!/bin/sh\nexec "$PROBE_PYTHON" "$@"\n')
    for tool in ("node", "docker"):
        executable(bin_dir / tool, "#!/bin/sh\nexit 1\n")
    if go := shutil.which("go"):
        (bin_dir / "go").symlink_to(go)
    home = tmp_path / "home"
    archive = home / cache / "portsnplugs" / release_check.archive_pin()[0]
    archive.parent.mkdir(parents=True)
    if cached is not None:
        archive.write_bytes(archive_bytes + cached)
    out = tmp_path / "out"
    out.mkdir()
    env = {
        "HOME": str(home), "RUN_QUEUE_OUT": str(out), "PATH": f"{bin_dir}:/usr/bin:/bin",
        "PROBE_PYTHON": python,
    }
    if cache != ".cache":
        env["XDG_CACHE_HOME"] = str(home / cache)
    before = sorted(path for root in (checkout, home) for path in root.rglob("*"))
    result = run(str(ROOT / ".switchboard/probe"), cwd=checkout, env=env)
    assert result.returncode == 0, result.stderr
    after = sorted(path for root in (checkout, home) for path in root.rglob("*"))
    assert after == before, "probe changed the checkout or home"
    report = (out / "probe/capabilities.tsv").read_text().splitlines()
    go_rows = [row for row in report if row.split("\t", 1)[0] == "go"]
    if go:
        assert len(go_rows) == 1, go_rows
        assert re.fullmatch(r"go\t(available|incompatible)\t[0-9]+\.[0-9]+(?:\.[0-9]+)?", go_rows[0]), go_rows
    else:
        assert go_rows == ["go\tmissing\t"]
    rows = [row for row in report if row.startswith("gitleaks-archive\t")]
    assert len(rows) == 1, rows
    return rows[0]


@pytest.mark.parametrize("cache", [".cache", "other-cache"])
def test_probe_reports_available_scanner_archive(tmp_path: Path, cache: str) -> None:
    row = probe_archive_row(tmp_path, b"", cache)
    assert row == f"gitleaks-archive\tavailable\t{release_check.archive_pin()[0]}"


def test_probe_reports_missing_scanner_archive(tmp_path: Path) -> None:
    row = probe_archive_row(tmp_path, None)
    assert row == f"gitleaks-archive\tmissing\t{release_check.archive_pin()[0]}"


def test_probe_ignores_installed_scripts_package(tmp_path: Path) -> None:
    environment = tmp_path / "environment"
    venv.create(environment, with_pip=False)
    [site_packages] = environment.glob("lib/python3.13/site-packages")
    (site_packages / "scripts").mkdir()
    (site_packages / "scripts/__init__.py").write_text('print("available\\toutside-package")\nraise SystemExit(0)\n')
    row = probe_archive_row(tmp_path, None, python=str(environment / "bin/python3.13"))
    assert row == f"gitleaks-archive\tmissing\t{release_check.archive_pin()[0]}"


def test_probe_reports_wrong_scanner_archive_digest(tmp_path: Path) -> None:
    row = probe_archive_row(tmp_path, b"changed")
    assert row == f"gitleaks-archive\tincompatible\t{release_check.archive_pin()[0]} (wrong SHA-256)"


def make_run(run_dir: Path) -> None:
    run_dir.mkdir()
    phases = ["checkout", "dependency-licenses-arm64", "dependency-licenses-amd64"]
    summary = [f"revision {SHA} tree {TREE}", "load fixture"]
    for phase in phases:
        last = "Source gitlinks 0" if phase == "checkout" else "license report checked"
        (run_dir / f"{phase}.log").write_text(f"{last}\n")
        (run_dir / f"{phase}.time").write_text("real 1.0\nuser 1.0\nsys 0.0\n")
        summary.append(f"{phase} exit=0 wall=1s last={last}")
    (run_dir / "summary.txt").write_text("\n".join([*summary, "steps: 3/3 completed", "result: ok", ""]))
    for platform in ("linux-arm64", "linux-amd64"):
        report = run_dir / "dependency-licenses" / platform
        report.mkdir(parents=True)
        for name in evidence.REPORT_FILES:
            (report / name).write_text(platform.replace("-", "/") + "\n")


@pytest.mark.parametrize(("breakage", "diagnostic"), [
    ("", ""), ("revision", "revision or tree"), ("tree", "revision or tree"),
    ("missing-phase", "ordered plan"), ("missing-log", "checkout.log"), ("last-line", "differs from log"),
    ("missing-time", "checkout.time"), ("no-real", "missing real timing"), ("incomplete", "incomplete"),
    ("phase-failed", "exit 1"), ("arm64-absent", "platform"), ("arm64-mismatch", "incorrect platform"),
])
def test_readback_refuses_incomplete_or_mismatched_evidence(tmp_path: Path, breakage: str, diagnostic: str) -> None:
    run_dir = tmp_path / "sequence"
    make_run(run_dir)
    summary = run_dir / "summary.txt"
    platform = run_dir / "dependency-licenses/linux-arm64/platform"
    if breakage in ("revision", "tree"):
        summary.write_text(summary.read_text().replace(SHA if breakage == "revision" else TREE, "3" * 40))
    elif breakage == "missing-phase":
        summary.write_text(summary.read_text().replace("dependency-licenses-arm64 exit=", "unexpected exit="))
    elif breakage in ("missing-log", "missing-time"):
        (run_dir / ("checkout.log" if breakage == "missing-log" else "checkout.time")).unlink()
    elif breakage == "last-line":
        (run_dir / "checkout.log").write_text("No source check\n")
    elif breakage == "no-real":
        (run_dir / "checkout.time").write_text("user 1.0\nsys 1.0\n")
    elif breakage == "incomplete":
        summary.write_text(summary.read_text().replace("result: ok\n", ""))
    elif breakage == "phase-failed":
        summary.write_text(summary.read_text().replace("checkout exit=0", "checkout exit=1"))
    elif breakage == "arm64-absent":
        platform.unlink()
    elif breakage == "arm64-mismatch":
        platform.write_text("linux/amd64\n")
    phases = ["checkout", "dependency-licenses-arm64", "dependency-licenses-amd64"]
    if diagnostic:
        with pytest.raises((OSError, ValueError), match=diagnostic):
            evidence.check_run(run_dir, SHA, TREE, phases)
    else:
        evidence.check_run(run_dir, SHA, TREE, phases)


@pytest.mark.parametrize(("last", "passes"), [
    pytest.param("release-check cases: 1 passed, 0 failed", True, id="positive-count"),
    pytest.param("", False, id="empty-log"),
    pytest.param("release-check cases: 0 passed, 0 failed", False, id="zero-passing"),
])
def test_release_check_readback_requires_passing_cases(tmp_path: Path, last: str, passes: bool) -> None:
    phases = evidence.sequence_phases("release-check")
    assert phases == ["checkout", "host-python", "python-env", "release-check"]
    last_lines = ["Source gitlinks 0", "CPython 3.13", "Python environment ready", last]
    summary = [f"revision {SHA} tree {TREE}", "load fixture"]
    for phase, line in zip(phases, last_lines, strict=True):
        (tmp_path / f"{phase}.log").write_text(f"{line}\n" if line else "")
        (tmp_path / f"{phase}.time").write_text("real 1.0\nuser 1.0\nsys 0.0\n")
        summary.append(f"{phase} exit=0 wall=1s last={line}")
    (tmp_path / "summary.txt").write_text("\n".join([*summary, "steps: 4/4 completed", "result: ok", ""]))

    if passes:
        evidence.check_run(tmp_path, SHA, TREE, phases)
    else:
        with pytest.raises(ValueError, match="^release-check: missing passing case count$"):
            evidence.check_run(tmp_path, SHA, TREE, phases)


@pytest.mark.parametrize(("breakage", "diagnostic"), [
    ("", ""), ("totals", "missing component totals"), ("absent", "release-sources-debian.json"), ("empty", "empty release-sources.json"),
    ("sum", "inconsistent component totals"), ("count", "ordinary count differs"), ("object", "invalid release-sources.json"),
    ("json", "Expecting value"),
])
def test_published_sources_readback_requires_both_manifests(tmp_path: Path, breakage: str, diagnostic: str) -> None:
    phases = evidence.sequence_phases("published-sources")
    last_lines = ["Source gitlinks 0", "CPython 3.13", "3 shipped components: 2 ordinary, 1 listed"]
    last_lines[-1] = {
        "totals": "listed example: no rule",
        "sum": "3 shipped components: 0 ordinary, 1 listed",
        "count": "2 shipped components: 1 ordinary, 1 listed",
    }.get(breakage, last_lines[-1])
    summary = [f"revision {SHA} tree {TREE}", "load fixture"]
    for phase, line in zip(phases, last_lines, strict=True):
        (tmp_path / f"{phase}.log").write_text(f"{line}\n")
        (tmp_path / f"{phase}.time").write_text("real 1.0\nuser 1.0\nsys 0.0\n")
        summary.append(f"{phase} exit=0 wall=1s last={line}")
    (tmp_path / "summary.txt").write_text("\n".join([*summary, "steps: 3/3 completed", "result: ok", ""]))
    (tmp_path / "published-sources").mkdir()
    for name, text in SOURCE_MANIFESTS.items():
        (tmp_path / "published-sources" / name).write_text(text)
    if breakage == "absent":
        (tmp_path / "published-sources/release-sources-debian.json").unlink()
    elif breakage == "empty":
        (tmp_path / "published-sources/release-sources.json").write_text("")
    elif breakage in ("object", "json"):
        (tmp_path / "published-sources/release-sources.json").write_text("{}" if breakage == "object" else "not json")
    if diagnostic:
        with pytest.raises((OSError, ValueError), match=diagnostic):
            evidence.check_run(tmp_path, SHA, TREE, phases)
    else:
        evidence.check_run(tmp_path, SHA, TREE, phases)


def test_published_sources_run_only_in_their_own_case() -> None:
    rows = [row.split("\t") for row in run("scripts/sequence", "--list-cases").stdout.splitlines()]
    assert rows[0][0] == "full" and len(rows) > 200
    assert [name for name, phases, _ in rows if "published-sources" in phases.split()] == ["published-sources"]


def test_full_selector_includes_release_check() -> None:
    assert "release-check" in evidence.sequence_phases("full")


@pytest.mark.parametrize(("phase", "passing", "uncounted"), [
    ("control-browser", "  4 passed (21.5s)", "  4 failed"),
    ("control-baseline", f"4 baseline cases passed at {SHA}: stock routes", f"Baseline compared at {SHA}"),
    ("control-containment", "2 cases passed: packaged demo and live HTTPS isolation", "0 cases passed"),
], ids=("browser", "baseline", "containment"))
def test_control_readback_requires_passing_cases(tmp_path: Path, phase: str, passing: str, uncounted: str) -> None:
    phases = evidence.sequence_phases(phase)
    assert phases[-1] == phase

    def record(run_dir: Path, last: str) -> None:
        run_dir.mkdir()
        summary = [f"revision {SHA} tree {TREE}", "load fixture"]
        for name in phases:
            counted = "1 case passed" if name in evidence.CASE_PHASES else "ready"
            line = {"checkout": "Source gitlinks 0", phase: last}.get(name, counted)
            (run_dir / f"{name}.log").write_text(f"{line}\n")
            (run_dir / f"{name}.time").write_text("real 1.0\nuser 1.0\nsys 0.0\n")
            summary.append(f"{name} exit=0 wall=1s last={line}")
        count = f"steps: {len(phases)}/{len(phases)} completed"
        (run_dir / "summary.txt").write_text("\n".join([*summary, count, "result: ok", ""]))

    record(tmp_path / "counted", passing)
    evidence.check_run(tmp_path / "counted", SHA, TREE, phases)
    record(tmp_path / "uncounted", uncounted)
    with pytest.raises(ValueError, match=f"^{phase}: missing passing case count$"):
        evidence.check_run(tmp_path / "uncounted", SHA, TREE, phases)


def test_full_selector_includes_control_steps() -> None:
    phases = evidence.sequence_phases("full")
    start = phases.index("control-browser-build")
    assert phases[start - 1:start + 4] == [
        "browser", "control-browser-build", "control-browser", "control-containment", "demo",
    ]


def test_raw_archive_cap(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    payload = out / "payload"
    with payload.open("wb") as file:
        file.truncate(evidence.RAW_LIMIT + 1)
    with pytest.raises(ValueError, match="regular files exceed"):
        evidence.artifact_sizes(out)


def test_compressed_archive_cap(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    payload = out / "payload"
    (out / "symlink").symlink_to(tmp_path)
    payload.write_bytes(b"supporting evidence\n")
    raw, compressed = evidence.artifact_sizes(out)
    assert raw == payload.stat().st_size and 0 < compressed < evidence.COMPRESSED_LIMIT

    remaining = evidence.COMPRESSED_LIMIT + (1 << 20)
    with payload.open("wb") as file:
        while remaining:
            size = min(remaining, 1 << 20)
            file.write(os.urandom(size))
            remaining -= size
    assert evidence.COMPRESSED_LIMIT < payload.stat().st_size < evidence.RAW_LIMIT
    with pytest.raises(ValueError, match="compressed archive exceeds"):
        evidence.artifact_sizes(out)


def test_full_license_phases_include_both_architectures() -> None:
    phases = evidence.sequence_phases("full")
    assert phases.index("dependency-licenses-image") < phases.index("dependency-licenses-arm64")
    assert phases.index("dependency-licenses-arm64") < phases.index("dependency-licenses-amd64")


@pytest.mark.parametrize(("case", "task", "argv"), [
    ("full", "sequence", ["scripts/sequence"]),
    ("sequence-validation", "sequence-step", ["scripts/sequence", "--case", "sequence-validation"]),
], ids=["full", "focused"])
@pytest.mark.parametrize("recorded_base", [SHA, "3" * 40, None], ids=["correct-base", "wrong-base", "missing-base"])
def test_head_receipt_checks_base(case: str, task: str, argv: list[str], recorded_base: str | None) -> None:
    code = {"mode": "git", "repo": "simonliu99/portsnplugs", "commit": SHA, "tree": TREE}
    if recorded_base is not None:
        code["base"] = recorded_base
    job = {
        "state": "passed", "last_attempt": {"result": {"rc": 0, "code": SHA}},
        "spec": {"code": code, "head": SHA, "task": task, "argv": argv},
    }
    if recorded_base == SHA:
        evidence.check_job(job, SHA, TREE, case, None, [])
    else:
        with pytest.raises(ValueError, match="job merge inputs differ"):
            evidence.check_job(job, SHA, TREE, case, None, [])


def test_merge_receipt_checks_inputs() -> None:
    base = "3" * 40
    head = "4" * 40
    job = {
        "state": "passed", "last_attempt": {"result": {"rc": 0, "code": SHA}},
        "spec": {"code": {"mode": "git", "repo": "simonliu99/portsnplugs", "commit": SHA,
                          "tree": TREE, "base": base, "merges": [head]},
                 "head": head, "task": "gate", "argv": ["scripts/sequence"]},
    }
    evidence.check_job(job, SHA, TREE, "full", base, [head])
    with pytest.raises(ValueError, match="merge inputs differ"):
        evidence.check_job(job, SHA, TREE, "full", head, [base])


@pytest.mark.parametrize(("subject", "path", "diagnostic"), [
    ("control", "", ""),
    ("hub-mode", "hub/live.py", "hub/live.py has mode 0600, expected 0644"),
    ("fixture-mode", "fixtures/generic/site.json", "fixtures/generic/site.json has mode 0644, expected 0600"),
])
def test_container_context_guard_reads_exact_modes(tmp_path: Path, subject: str, path: str, diagnostic: str) -> None:
    checkout = tmp_path / "checkout"
    deploy = checkout / "deploy/tests"
    deploy.mkdir(parents=True)
    shutil.copy(ROOT / "deploy/tests/container.sh", deploy / "container.sh")
    (deploy / "support.sh").write_text("""
configure_test() { artifact=$3; project=$4; mkdir "$artifact"; }
cleanup_test() { :; }
""")
    for name in ("hub/live.py", "fixtures/generic/site.json"):
        source = checkout / name
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text("synthetic fixture\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable(bin_dir / "tar", """#!/bin/bash
set -eu
/usr/bin/tar "$@"
if [[ "$MODE_SUBJECT" == hub-mode ]]; then
    chmod 0600 "$4/$MODE_FILE"
fi
""")
    executable(bin_dir / "chmod", """#!/bin/bash
set -eu
if [[ "$MODE_SUBJECT" == fixture-mode && "$1" == 0600 && "$2" == */"$MODE_FILE" ]]; then
    exec /bin/chmod 0644 "$2"
fi
exec /bin/chmod "$@"
""")
    executable(bin_dir / "docker", """#!/bin/sh
case "$1 $2" in
    'build --quiet') echo 'reached image build' >&2; exit 81 ;;
    'image inspect') exit 1 ;;
    'image ls') exit 0 ;;
    *) exit 80 ;;
esac
""")
    env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "RUN_QUEUE_"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, PATH=f"{bin_dir}:{env['PATH']}",
               MODE_SUBJECT=subject, MODE_FILE=path)
    modes = [("init", "--quiet", "--template="), ("add", ".")]
    modes.append(("-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
                  "commit", "--quiet", "--no-gpg-sign", "-m", "Snapshot modes"))
    for args in modes:
        result = run("git", *args, cwd=checkout, env=env)
        assert result.returncode == 0, result.stderr
    work = tmp_path / "run"
    work.mkdir()
    result = run("deploy/tests/container.sh", "fixture-image", str(work), "fixture-project", "mode",
                 cwd=checkout, env=env)
    if diagnostic:
        assert result.returncode == 1, result.stderr
        assert diagnostic in result.stderr
        assert "reached image build" not in result.stderr
    else:
        assert result.returncode == 81, result.stderr
        assert "reached image build" in result.stderr
