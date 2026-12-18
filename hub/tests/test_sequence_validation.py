import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import sequence_evidence as evidence

ROOT = Path(__file__).resolve().parents[2]
SHA, TREE = "1" * 40, "2" * 40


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
    executable(shim, f"""#!{sys.executable}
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
               RUN_QUEUE_BIN=str(shim), RUN_QUEUE_OUT=str(tmp_path / "out"))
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


def test_registered_selector(sequence: tuple[Path, dict[str, str]], tmp_path: Path) -> None:
    checkout, env = sequence
    legacy = tmp_path / "Code/agent-workflow/scripts/run-queue"
    executable(legacy, "#!/bin/sh\nexit 90\n")
    result = run("scripts/sequence", "--case", "image-metadata", cwd=checkout, env=env)
    calls_file = tmp_path / "calls"
    assert calls_file.is_file(), "the worker shim was bypassed"
    calls = [json.loads(line) for line in calls_file.read_text().splitlines()]
    assert calls[0] == ["inside"]
    assert calls[1] == ["plan", "checkout", "image", "image-metadata"]
    assert [call[:3] for call in calls[2:]] == [
        ["step", "checkout", "--log"], ["step", "image", "--log"], ["step", "image-metadata", "--log"],
    ]
    build = calls[3]
    flag = build.index("--platform")
    assert build[flag - 2:flag + 2] == ["docker", "build", "--platform", "linux/arm64"]
    assert result.returncode == 0, result.stderr
    revision = run("git", "rev-parse", "HEAD", cwd=checkout, env=env).stdout.strip()
    summary = (tmp_path / "out/sequence/summary.txt").read_text().splitlines()
    assert summary[0] == f"revision {revision} tree {env['RUN_QUEUE_TREE']}"
    assert summary[-2:] == ["steps: 3/3 completed", "result: ok"]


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
    result = run("git", "add", "deploy", cwd=checkout, env=env)
    assert result.returncode == 0, result.stderr
    result = run(
        "git", "-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
        "commit", "--quiet", "--no-gpg-sign", "-m", "Add promotion script", cwd=checkout, env=env,
    )
    assert result.returncode == 0, result.stderr
    env["RUN_QUEUE_TREE"] = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env).stdout.strip()
    shim = Path(env["RUN_QUEUE_BIN"])
    with shim.open("a") as script:
        script.write(
            '\nif sys.argv[1:3] == ["step", "image-promotion"]:\n'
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
case "$2" in
    http://127.0.0.1:49152/v2/) exit 0 ;;
    */image-promotion-stage.tar)
        test -s "$2" || exit 79
        printf 'controlled promotion consumer refusal\\n' >&2
        exit 86 ;;
    *) exit 80 ;;
esac
""")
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


@pytest.mark.parametrize(("version", "expected"), [("1.47", "incompatible"), ("1.48", "available"), ("", "unverified")])
def test_probe_checks_api_without_mutating_docker(tmp_path: Path, version: str, expected: str) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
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
    out = tmp_path / "out"
    out.mkdir()
    env = {**os.environ, "RUN_QUEUE_OUT": str(out), "PATH": f"{bin_dir}:{os.defpath}"}
    result = run(".switchboard/probe", env=env)
    assert result.returncode == 0, result.stderr
    assert not forbidden.exists()
    report = (out / "probe/capabilities.tsv").read_text()
    assert f"docker-api\t{expected}\t" in report
    assert "builder-linux-arm64\tavailable\t" in report
    assert "builder-linux-amd64\tavailable\t" in report
    assert "runtime-linux-arm64\tunverified\t" in report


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


def test_archive_limits_independent(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    payload = out / "payload"
    with payload.open("wb") as file:
        file.truncate(evidence.RAW_LIMIT + 1)
    with pytest.raises(ValueError, match="regular files exceed"):
        evidence.artifact_sizes(out)
    payload.unlink()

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
