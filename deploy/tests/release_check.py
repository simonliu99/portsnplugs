from __future__ import annotations

import argparse
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib
import traceback
from collections.abc import Callable, Sequence
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from scripts import release_check as rc

ROOT = Path(__file__).resolve().parents[2]
SOURCE = rc.POLICY / "release_check.py"
TERM = b"synth" + b"q"
SYNTHETIC_EMAIL = b"tester" + b"@" + b"example.invalid"
PRIVATE_EMAIL = b"synthetic" + b"@" + b"example-release.dev"
PRIVATE_IP = b".".join((b"192", b"168", b"97", b"36"))
SECOND_IP = b".".join((b"192", b"168", b"97", b"37"))
CANDIDATE = "v1.2.3"
TAG_REF = f"refs/tags/{CANDIDATE}"
type Case = Callable[[Fixture, str], None]
CASES: dict[str, Case] = {}


def case(*names: str) -> Callable[[Case], Case]:
    def register(test: Case) -> Case:
        for name in names:
            assert name not in CASES
            CASES[name] = test
        return test
    return register


def call(args: list[str | Path], cwd: Path, env: dict[str, str],
         *, data: bytes | None = None, expected: int = 0) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(args, cwd=cwd, env=env, input=data, capture_output=True, timeout=60)
    assert result.returncode == expected, (
        f"{Path(args[0]).name} exit {result.returncode}, expected {expected}: "
        f"{result.stderr.decode(errors='replace')}"
    )
    return result


class Fixture:
    def __init__(self, directory: Path, scanner: Path, archive: Path) -> None:
        self.directory = directory
        self.directory.mkdir(mode=0o700)
        self.scanner = scanner
        self.archive = archive
        self.home = directory / "home"
        self.home.mkdir()
        self.env = rc.git_env(directory)
        self.env.update({
            "GIT_AUTHOR_NAME": "Synthetic", "GIT_COMMITTER_NAME": "Synthetic",
            "GIT_AUTHOR_EMAIL": SYNTHETIC_EMAIL.decode(), "GIT_COMMITTER_EMAIL": SYNTHETIC_EMAIL.decode(),
            "GIT_AUTHOR_DATE": "2001-01-01T12:00:00Z", "GIT_COMMITTER_DATE": "2001-01-01T12:00:00Z",
        })
        self.repo = directory / "checkout"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "master", "--template=")
        self.write("seed.txt", b"ordinary test history\n")
        self.commit("root")
        self.remote = directory / "remote.git"
        self.work_root = directory / "work"
        self.work_root.mkdir()
        self.policy = directory / "policy"
        self.policy.mkdir()
        for name in rc.POLICY_FILES[:2]:
            shutil.copyfile(rc.POLICY / name, self.policy / name)
        self.gaps()
        self.exceptions()
        self.terms = directory / "terms.txt"
        self.dispositions = directory / "dispositions.tsv"
        self.last_run = directory
        self.output = ""
        self.runs = 0

    def git(self, *args: str | Path, cwd: Path | None = None,
            data: bytes | None = None, expected: int = 0) -> bytes:
        return call(["git", *args], cwd or self.repo, self.env,
                    data=data, expected=expected).stdout.strip()

    def rev(self, expression: str = "HEAD", cwd: Path | None = None) -> str:
        return self.git("rev-parse", "--verify", expression, cwd=cwd).decode()

    def write(self, path: str, data: bytes) -> None:
        file = self.repo / path
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_bytes(data)

    def commit(self, message: str = "synthetic change") -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.rev()

    def prepare_remote(self) -> None:
        self.git("clone", "-q", "--mirror", "--template=", self.repo, self.remote, cwd=self.directory)

    def push(self, *refspecs: str, remote: Path | None = None) -> None:
        self.git("push", "-q", (remote or self.remote).as_uri(), *refspecs)

    def tag(self, name: str = CANDIDATE, message: str = "synthetic tag",
            target: str = "HEAD") -> str:
        self.git("tag", "-a", name, "-m", message, target)
        return self.rev(f"refs/tags/{name}")

    def gaps(self, *rows: tuple[str, str, str]) -> None:
        rc.write_rows(self.policy / "release-check-gaps.tsv",
                      [("kind", "object", "commit", "issue"), *[(*row, "#62") for row in rows]])

    def exceptions(self, *rows: tuple[object, ...]) -> None:
        rc.write_rows(self.policy / "release-check-exceptions.tsv",
                      [("rule", "object", "line", "column", "class"),
                       *[(*row, "synthetic-test-value") for row in rows]])

    def owner(self, raw: bytes = TERM, *rows: tuple[object, ...]) -> None:
        rc.write_record(self.terms, raw + b"\n")
        terms = b"\n".join(line.strip(b" \t\r") for line in raw.split(b"\n"))
        rc.write_record(self.dispositions, (
            f"terms-sha256 {rc.digest(terms)}\n"
            + "".join("\t".join(map(str, (*row, "false-positive"))) + "\n" for row in rows)
        ).encode())

    def new_run(self) -> Path:
        self.runs += 1
        self.last_run = self.directory / f"run-{self.runs}"
        self.last_run.mkdir(mode=0o700)
        return self.last_run

    def check(self, expected: int, reason: str = "none", *, tag: str | None = None,
              owner: bool = False, hooks: rc.Hooks | None = None, scanner: Path | None = None,
              setup_remote: bool = True, run: Path | None = None) -> dict[str, str]:
        if setup_remote and not self.remote.exists():
            self.prepare_remote()
        run = run or self.new_run()
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            result = rc.run_check(run, checkout=self.repo, tag=tag,
                                  terms=self.terms if owner else None,
                                  dispositions=self.dispositions if owner else None,
                                  work_root=self.work_root, scanner=scanner or self.scanner,
                                  remote=self.remote.as_uri(), production=False,
                                  policy=self.policy, hooks=hooks)
        self.output = out.getvalue()
        assert result == expected, f"check exit {result}, expected {expected}\n{self.output}"
        assert self.output.splitlines()[-1].endswith(f": {reason}"), (
            f"expected reason {reason}\n{self.output}"
        )
        record = run / "receipt.txt"
        if not record.exists():
            return {}
        data = record.read_bytes()
        assert self.output == data.decode() + f"{rc.parse_receipt(data, 'receipt-format')['result']}: {reason}\n"
        return rc.parse_receipt(data, "receipt-format")

    def receipt(self) -> Path:
        return self.last_run / "receipt.txt"

    def findings(self) -> list[list[str]]:
        return [row.split("\t") for row in
                (self.last_run / "private/findings.tsv").read_text().splitlines()]

    def term_locations(self) -> list[list[str]]:
        return [row.split("\t") for row in
                (self.last_run / "private/terms-private.tsv").read_text().splitlines()]

    def approved(self) -> str:
        return rc.digest(self.receipt().read_bytes())

    def ready_to_confirm(self, *, published: bool = False) -> dict[str, str]:
        self.prepare_remote()
        self.tag()
        if published:
            self.push(TAG_REF)
        self.owner()
        return self.check(0, tag=CANDIDATE, owner=True)

    def confirm(self, expected: int, reason: str = "none", *, stage: str = "pre",
                approved: str | None = None, remote: str | None = None,
                production: bool = False) -> str:
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = rc.confirm(self.last_run, approved or self.approved(), stage,
                                remote=remote or self.remote.as_uri(), production=production,
                                checkout=self.repo, work_root=self.work_root)
        out = output.getvalue()
        assert result == expected, f"{stage} exit {result}, expected {expected}\n{out}"
        if expected:
            assert out == f"incomplete: {reason}\n", f"{stage} expected {reason}, got {out}"
        return out

    def object(self, kind: str, raw: bytes) -> str:
        return self.git("hash-object", "--literally", "-w", "-t", kind, "--stdin", data=raw).decode()

    def tree_commit(self, entries: bytes, message: bytes = b"raw tree") -> str:
        tree = self.object("tree", entries)
        commit = self.git("commit-tree", tree, "-p", self.rev(), data=message + b"\n").decode()
        self.git("reset", "--hard", "-q", commit)
        return commit


def blob_entry(mode: bytes, name: bytes, oid: str) -> bytes:
    return mode + b" " + name + b"\0" + bytes.fromhex(oid)


def suppress(f: Fixture, rule: str, *, number: int = 0) -> None:
    match = [row for row in f.findings() if row[1] == rule][number]
    f.exceptions((match[1], match[3], match[4], match[5]))


def assert_found(f: Fixture, rule: str, locations: int = 1) -> None:
    actual = sum(row[1] == rule for row in f.findings())
    assert actual == locations, f"{rule} locations {actual}, expected {locations}"


def assert_canaries(receipt: dict[str, str]) -> None:
    assert int(receipt["exports"]) > 0
    assert receipt["canary_found"] == receipt["canary_expected"] == receipt["exports"]


@case("W1", "W2", "W3")
def merged_content(f: Fixture, label: str) -> None:
    path = "nuget.config"
    neutral = b"ordinary"
    first = b'<add key="Password"'
    last = b'value="' + b"p9MX3dwF" + b'"/>'
    separator = b"\n" * 8
    f.write(path, neutral + separator + neutral)
    f.commit()
    f.git("checkout", "-qb", "side")
    f.write(path, neutral + separator + last)
    f.commit()
    f.git("checkout", "-q", "master")
    f.write(path, first + separator + neutral)
    f.commit()
    f.git("merge", "--no-ff", "--no-commit", "side")
    if label == "W2":
        f.write("merge-only.txt", PRIVATE_IP)
    commit = f.commit("combined merge")
    if label == "W3":
        def newline_parse(raw: bytes) -> rc.Introductions:
            commits = {part.decode() for part in raw.split(b"\0")
                       if re.fullmatch(rc.OID.encode(), part)}
            return rc.Introductions(commits=commits)
        f.check(2, "inventory-mismatch", hooks=rc.Hooks(parse=newline_parse))
        return
    result = f.check(1)
    rule = "nuget-config-password" if label == "W1" else "pp-private-ipv4"
    assert_found(f, rule)
    assert all(row[6] == commit for row in f.findings() if row[1] == rule)
    assert int(result["merge_introductions"]) >= 1


@case("W4", "W6", "W7", "W8")
def extra_object(f: Fixture, label: str) -> None:
    f.prepare_remote()
    if label == "W4":
        f.git("checkout", "-qb", "side")
        f.write("side.txt", PRIVATE_IP)
        f.commit()
        f.push("HEAD:refs/pull/1/head")
        f.git("checkout", "-q", "master")
    elif label == "W6":
        f.commit(PRIVATE_IP.decode())
        f.push("master")
    else:
        f.tag(message=PRIVATE_IP.decode())
        if label == "W7":
            f.push(TAG_REF)
    f.check(1, tag=CANDIDATE if label == "W8" else None)
    assert_found(f, "pp-private-ipv4")


@case("W5", "T7", "T8")
def restored_content(f: Fixture, label: str) -> None:
    data = PRIVATE_IP if label == "W5" else TERM
    f.write("restore.txt", data)
    first = f.commit()
    oid = f.rev("HEAD:restore.txt")
    (f.repo / "restore.txt").unlink()
    f.commit()
    f.write("restore.txt", data)
    last = f.commit()
    if label == "W5":
        f.check(1)
        suppress(f, "pp-private-ipv4")
        result = f.check(0)
        assert result["excepted"] == "1"
        assert {row[6] for row in f.findings()} == {first, last}
    else:
        row = ("content-reuse", 1, oid, "restore.txt") if label == "T8" else \
            ("content", 1, oid, "restore.txt", first)
        f.owner(TERM, row)
        result = f.check(0 if label == "T8" else 1, owner=True)
        assert result["locations"] == "2"
        assert result["dispositioned"] == ("2" if label == "T8" else "1")


@case("W9", "W10", "W11", "W12", "W13", "W14", "W15a", "W15b")
def unsupported_history(f: Fixture, label: str) -> None:
    f.prepare_remote()
    hooks = rc.Hooks()
    reason = "tag-target"
    if label == "W9":
        f.tag(target="HEAD:seed.txt")
        f.push(TAG_REF)
    elif label == "W10":
        oid = f.git("hash-object", "-w", "--stdin", cwd=f.remote, data=b"orphaned blob").decode()
        f.git("update-ref", "refs/pull/9/head", oid, cwd=f.remote)
        reason = "ref-target"
    elif label == "W11":
        f.tag()
        f.tag("outer", target=CANDIDATE)
        f.push("refs/tags/outer")
    elif label == "W12":
        parent = f.rev()
        target = f.commit(PRIVATE_IP.decode())
        f.git("replace", target, parent)
        f.push("master", f"refs/replace/{target}")
        reason = "replace-ref"
    elif label == "W13":
        f.commit(PRIVATE_IP.decode())
        f.commit()
        f.push("master")
        def mark_shallow(mirror: Path) -> None:
            (mirror / "shallow").write_text(f.rev() + "\n")

        hooks.after_clone = mark_shallow
        reason = "shallow"
    elif label == "W14":
        old = f.rev("HEAD:seed.txt")
        f.write("seed.txt", b"replacement\n")
        f.commit()
        f.push("master")

        def delete_blob(mirror: Path) -> None:
            for obj in (mirror / "objects/pack").glob("*.pack"):
                out = mirror / obj.name
                obj.rename(out)
                for sidecar in obj.parent.glob(obj.stem + ".*"):
                    sidecar.unlink()
                f.git("unpack-objects", "-q", cwd=mirror, data=out.read_bytes())
            (mirror / "objects" / old[:2] / old[2:]).unlink()
            listed = f.git("rev-list", "--objects", "--all", "--missing=print", cwd=mirror)
            assert b"?" + old.encode() in listed.splitlines()

        hooks.after_clone = delete_blob
        reason = "missing-object"
    else:
        fault = b"\x01" if label == "W15a" else b"\xff"
        hooks.ls_remote_output = lambda raw: raw + f.rev().encode() + b"\trefs/heads/bad" + fault + b"\n"
        reason = "unsafe-name"
    f.check(2, reason, hooks=hooks)


@case("W16", "W17", "W22", "T22")
def raw_tree(f: Fixture, label: str) -> None:
    oid = f.rev("HEAD:seed.txt")
    if label in ("W16", "W17"):
        name = b".." if label == "W16" else b"mode.txt"
        mode = b"100644" if label == "W16" else b"100664"
        data = blob_entry(mode, name, oid)
        tree = f.object("tree", data)
        tip = f.git("commit-tree", tree, "-p", f.rev(), data=b"invalid entry\n").decode()
        f.prepare_remote()
        f.git("fetch", "-q", f.repo, tip, cwd=f.remote)
        f.git("update-ref", "refs/heads/master", tip, cwd=f.remote)
        f.check(2, "unsafe-name" if label == "W16" else "tree-mode")
    else:
        empty = f.object("tree", b"")
        name = TERM if label == "T22" else PRIVATE_IP
        f.tree_commit(blob_entry(b"40000", name, empty) + blob_entry(b"100644", b"seed.txt", oid))
        if label == "T22":
            f.owner()
            result = f.check(1, owner=True)
            assert result["locations"] == "1"
        else:
            f.check(1)
            assert f.findings()[0][2] == "path-name"


@case("W18", "W19", "W20", "W21a", "W21b", "W21c", "W23")
def object_classification(f: Fixture, label: str) -> None:
    if label == "W19":
        raw = f.git("cat-file", "commit", "HEAD") + b"\n\xff\n"
        tip = f.object("commit", raw)
        f.git("reset", "-q", "--hard", tip)
        f.check(2, "binary")
    elif label.startswith("W21"):
        link = f.rev()
        tree = blob_entry(b"160000", b"nested", link)
        commit = f.tree_commit(tree)
        if label != "W21c":
            f.gaps(("gitlink", link, commit if label == "W21a" else "a" * 40))
        if label == "W21c":
            f.write("ordinary.txt", PRIVATE_IP)
            f.commit()
        result = f.check(0 if label == "W21a" else 2, "none" if label == "W21a" else "gitlink")
        assert result["gaps"] == ("1" if label == "W21a" else "0")
        assert result["unresolved_gaps"] == ("0" if label == "W21a" else "1")
        assert_canaries(result)
        if label == "W21c":
            assert result["unexcepted"] == "1", "pending gitlink concealed a scanner finding"
            assert_found(f, "pp-private-ipv4")
    else:
        lfs = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"1" * 64 + b"\nsize 15\n"
        data = {"W18": b"part\0part", "W20": lfs, "W23": TERM}[label]
        f.write("sample.txt", data)
        f.commit()
        if label == "W23":
            (f.repo / "sample.txt").chmod(0o755)
            f.commit()
            f.owner()
            assert f.check(1, owner=True)["locations"] == "1"
        else:
            f.check(2, "binary" if label == "W18" else "lfs")


@case("W24", "C1", "C2", "C3", "C4", "C5", "C6", "C7", "C10")
def candidate(f: Fixture, label: str) -> None:
    f.prepare_remote()
    if label == "W24":
        f.tag()
        f.commit()
        f.push("master")
        f.git("checkout", "-q", CANDIDATE)
        f.check(2, "head-not-master", tag=CANDIDATE)
    elif label == "C1":
        def add_ref(_: str) -> None:
            f.git("update-ref", "refs/pull/1/head", f.rev(), cwd=f.remote)
        f.check(2, "snapshot-mismatch", hooks=rc.Hooks(between_clone_and_list=add_ref))
    elif label in ("C2", "C3", "C4", "C5"):
        name = "release-1" if label == "C4" else CANDIDATE
        if label == "C2":
            f.git("tag", name)
        else:
            f.tag(name)
        if label == "C3":
            f.commit()
        if label == "C5":
            f.push(TAG_REF)
            f.git("tag", "-d", name)
            f.tag(name, "moved")
        reason = {"C2": "tag-lightweight", "C3": "tag-peel", "C4": "tag-name",
                  "C5": "tag-published-mismatch"}[label]
        f.check(2, reason, tag=name)
    elif label == "C6":
        f.write("dirty", b"ordinary")
        f.check(2, "checkout-dirty")
    elif label == "C7":
        run = f.new_run()
        (run / "existing").touch()
        f.check(2, "run-dir", run=run)
    else:
        f.commit()
        f.check(2, "head-not-in-snapshot")


def rewrite_env(f: Fixture, other: Path) -> dict[str, str]:
    source, target = f.remote.as_uri(), other.as_uri()
    key = f"url.{target}.insteadOf"
    xdg = f.home / "xdg"
    (xdg / "git").mkdir(parents=True, exist_ok=True)
    lines = f'[url "{target}"]\n\tinsteadOf = {source}\n\tpushInsteadOf = {source}\n'
    (f.home / ".gitconfig").write_text(lines)
    (xdg / "git/config").write_text(lines)
    f.git("config", "--local", key, source)
    return {
        "HOME": str(f.home), "XDG_CONFIG_HOME": str(xdg),
        "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": key, "GIT_CONFIG_VALUE_0": source,
        "GIT_CONFIG_PARAMETERS": f"'{key}={source}'",
    }


@case("C8", "C9")
def check_endpoint(f: Fixture, label: str) -> None:
    f.prepare_remote()
    other = f.directory / "other.git"
    f.git("clone", "-q", "--mirror", f.remote, other)
    f.git("checkout", "-qb", "only-at-a")
    f.write("only-at-a", PRIVATE_IP)
    f.commit()
    f.push("only-at-a")
    f.git("checkout", "-q", "master")
    values = rewrite_env(f, other)
    with patch.dict(os.environ, values):
        if label == "C8":
            assert f.check(1)["snapshot_refs"] == "2"
            assert_found(f, "pp-private-ipv4")
        else:
            def inject(env: dict[str, str]) -> None:
                env["GIT_CONFIG_PARAMETERS"] = values["GIT_CONFIG_PARAMETERS"]
            f.check(2, "endpoint", hooks=rc.Hooks(git_env_extra=inject))


@case("S1", "D3a", "D4", "D5", "D6")
def run_contract(f: Fixture, label: str) -> None:
    if label == "D6":
        f.prepare_remote()
        run = f.new_run()
        output = io.StringIO()
        with redirect_stdout(output):
            status = rc.run_check(run, checkout=f.repo, remote=f.remote.as_uri(), archive=f.archive)
        assert status == 2 and output.getvalue() == "incomplete: unsafe-output\n"
        assert not (run / "receipt.txt").exists()
        return
    if label == "D5":
        def fail(stage: str) -> None:
            raise OSError(TERM.decode() + stage)
        output = io.StringIO()
        with redirect_stdout(output):
            status = rc.run_check(f.new_run(), checkout=f.repo, scanner=f.scanner,
                                  remote=f.remote.as_uri(), production=False,
                                  work_root=f.work_root, hooks=rc.Hooks(fail_at=fail))
        assert status == 2 and output.getvalue().splitlines()[0] == "OSError"
        assert "incomplete: internal\n" in output.getvalue() and TERM.decode() not in output.getvalue()
        return
    if label == "D3a":
        f.check(0)
        assert not any(f.work_root.iterdir()), "work retained after clean"
        f.write("hit.txt", PRIVATE_IP)
        f.commit()
        f.push("master")
        f.check(1)
        assert not any(f.work_root.iterdir()), "work retained after finding"
        f.write("dirty", b"ordinary")
        f.check(2, "checkout-dirty")
        assert not any(f.work_root.iterdir()), "work retained after refusal"
        return
    result = f.check(0)
    assert result["findings"] == "0"
    assert_canaries(result)
    if label == "D4":
        private = f.last_run / "private"
        assert private.stat().st_mode & 0o777 == 0o700
        assert {item.stat().st_mode & 0o777 for item in private.iterdir()} == {0o600}


@case("S2", "S4", "S6", "S7", "S7b", "D1b")
def scanner_guards(f: Fixture, label: str) -> None:
    content = PRIVATE_IP
    if label == "S2":
        content = b"q" * 236 + b"ustar\n" + content
        assert rc.export_bytes(content)[257:262] == b"ustar"
    elif label in ("S6", "D1b"):
        content = b"curl " + b"-u " + b'"synthetic:' + b'Fu9Vc3RdQw" #' + b" gitleaks:allow"
    f.write("value.txt", content)
    f.commit()
    oid = f.rev("HEAD:value.txt")
    hooks = rc.Hooks()
    if label == "S4":
        hooks.before_scan = lambda work: (work / "export1/b" / oid).chmod(0)
    if label in ("S7", "S7b"):
        fingerprint = f"export2/p/{oid}-none/x.txt:pp-private-ipv4:2"
        def inject_ignore(work: Path) -> None:
            (work / ".gitleaksignore").write_text(fingerprint + "\n")
            if label == "S7b":
                probe = f.directory / "source-probe"
                export = probe / f"export2/p/{oid}-none/x.txt"
                export.parent.mkdir(parents=True)
                shutil.copyfile(work / export.relative_to(probe), export)
                ignore = probe / "empty-ignore"
                ignore.mkdir()
                report = f.directory / "source-probe.json"
                args: list[str | Path] = [f.scanner, "dir", ".", "--config", work / "config-2.toml",
                        "--gitleaks-ignore-path", ignore, "--report-format", "json",
                        "--report-path", report, "--redact=100", "--exit-code", "10", "--no-banner"]
                call(args, probe, f.env, expected=10)
                hits = json.loads(report.read_bytes())
                found = [hit["Fingerprint"] for hit in hits if hit["RuleID"] == "pp-private-ipv4"]
                assert found == [fingerprint], "ignore fingerprint differs under source dot"
                (probe / ".gitleaksignore").write_text(fingerprint + "\n")
                call(args, probe, f.env, expected=10)
                hits = json.loads(report.read_bytes())
                assert [hit["RuleID"] for hit in hits] == ["pp-canary"]
        hooks.before_scan = inject_ignore
    if label in ("S2", "S4"):
        f.check(2, "canary-missing", hooks=hooks)
    else:
        f.check(1, hooks=hooks)
        assert_found(f, "curl-auth-user" if label in ("S6", "D1b") else "pp-private-ipv4")
        if label == "D1b":
            for marker in ("Finding:", "RuleID", "export1/", "export2/"):
                assert marker not in f.output


@case("S3", "S9a", "S9b", "S9c", "S9d", "S11")
def fake_report(f: Fixture, label: str) -> None:
    f.write("report-fixture.txt", b"plain object")
    f.commit()
    oid = f.rev("HEAD:report-fixture.txt")
    if label == "S11":
        f.exceptions(("synthetic-rule", oid, 1, 2))
    fake = f.directory / "fake-scanner"
    source = f"""#!{sys.executable}
from pathlib import Path
import json
import sys

args = sys.argv[1:]
if args == ['version']:
    print({rc.VERSION!r})
    raise SystemExit(0)
label = {label!r}
report = Path(args[args.index('--report-path') + 1])
paths = sorted(path for path in Path(args[1]).rglob('*') if path.is_file())
def hit(path, rule, line, column=2):
    return dict(File=str(path), RuleID=rule, StartLine=line, EndLine=line,
                StartColumn=column, EndColumn=column)
hits = [hit(path, 'pp-canary', path.read_bytes().count(b'\\n')) for path in paths]
if label == 'S3':
    assert len(hits) > 1
    hits[0] = hits[-1]
if label == 'S9a':
    report.write_text('[]')
    raise SystemExit(1)
if label == 'S9b':
    raise SystemExit(10)
if label == 'S9c':
    report.write_text('not JSON')
    raise SystemExit(10)
if label == 'S9d':
    hits.append(hit('another-root/file', 'synthetic-rule', 2))
if label == 'S11' and args[1] == 'export1':
    path = Path('export1/b') / {oid!r}
    assert path in paths
    hits.extend([hit(path, 'synthetic-rule', 2)] * 2)
report.write_text(json.dumps(hits))
raise SystemExit(10)
"""
    fake.write_text(source)
    fake.chmod(0o700)
    reason = {"S3": "canary-missing", "S9a": "scanner-exit", "S9b": "scanner-report",
              "S9c": "scanner-report", "S9d": "unknown-export", "S11": "ambiguous-coordinates"}[label]
    f.check(2, reason, scanner=fake)


@case("S5a", "S5b", "S5c", "S5d", "S5d2", "S5e1", "S5e2", "S5f", "T24", "T24b", "T25")
def content_bounds(f: Fixture, label: str) -> None:
    tag = None
    owner = label.startswith("T")
    if label == "S5c":
        f.commit("q" * 150_000)
    elif label in ("S5d", "S5d2"):
        f.prepare_remote()
        tag = CANDIDATE
        oid = f.tag(message="q" * 150_000)
        if label == "S5d2":
            f.gaps(("oversize", oid, "-"))
    elif label == "S5f":
        f.prepare_remote()
        tree = f.object("tree", b"")
        for _ in range(400):
            tree = f.object("tree", blob_entry(b"40000", b"q" * 250, tree))
        tip = f.git("commit-tree", tree, "-p", f.rev(), data=b"long path\n").decode()
        f.push(f"{tip}:refs/pull/9/head")
    else:
        if label == "S5e1":
            suffix = b"\n" + PRIVATE_IP + b"\n"
            data = b"q" * (99_000 - len(rc.export_bytes(suffix))) + suffix
            assert len(rc.export_bytes(data)) == 99_000
        elif label == "S5e2":
            data = b"q" * (99_001 - len(rc.export_bytes(b"x"))) + b"q"
            assert len(rc.export_bytes(data)) == 99_001
        elif label == "T25":
            data = b"q\0" + TERM + b"\n"
        else:
            marker = TERM if owner else PRIVATE_IP
            data = b"q" * (125_000 - len(marker) // 2) + marker + b"\n" + b"q" * 25_000
        f.write("large.txt", data)
        commit = f.commit()
        if owner or label == "S5b":
            f.gaps(("binary" if label == "T25" else "oversize", f.rev("HEAD:large.txt"), commit))
        if owner:
            f.owner()
    if owner or label == "S5e1":
        result = f.check(1, owner=owner)
        assert_canaries(result)
        if owner:
            assert result["locations"] == result["gaps"] == "1"
        else:
            assert_found(f, "pp-private-ipv4")
    elif label in ("S5b", "S5d2"):
        assert f.check(0, tag=tag)["gaps"] == "1"
    else:
        receipt = f.check(2, "oversize", tag=tag)
        if label == "S5f":
            assert ("coverage commits 2 tags 0 trees 402 blobs 1 introductions 1 merge-introductions 0 "
                    "names 403 refs 2 exports 0 gaps 0 local-links 0 unresolved-gaps 0\n") in f.output, receipt


@case("L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9")
def lockfile_link(f: Fixture, label: str) -> None:
    relative = "../package-source"
    target = {"L2": rc.NPM_REGISTRY + "synthetic", "L3": "../" + relative,
              "L7": relative, "L9": "./synthetic%3Apackage"}.get(label, ".././package-source")
    record = {"resolved": target, "link": label != "L5"}
    packages = {"node_modules/synthetic": record}
    if label != "L8":
        location = {"L2": target, "L3": target, "L9": "synthetic%3Apackage"}.get(label, relative)
        packages[location] = {"name": "synthetic", "version": "1.0.0"}
    lockfile = {"lockfileVersion": 3, "packages": packages, "padding": "q" * 100_000}
    payload = json.dumps(lockfile).encode()
    assert len(rc.export_bytes(payload)) > 99_000
    f.write(rc.NPM_LOCK, payload)
    introduction = f.commit()
    oid = f.rev("HEAD:" + rc.NPM_LOCK)
    rows = []
    if label != "L6":
        rows.append(("oversize", oid, introduction))
    if label != "L4":
        rows.append(("local-link", oid, introduction))
    if label == "L7":
        copied_path = "copied-lock.json"
        f.write(copied_path, payload)
        copy_commit = f.commit()
        assert f.rev("HEAD:" + copied_path) == oid
        rows.append(("oversize", oid, copy_commit))
        f.owner(copied_path.encode(), ("path", 1, copied_path))
    f.gaps(*rows)
    if label == "L6":
        result = f.check(2, "oversize")
        assert result["gaps"] == "0" and result["unresolved_gaps"] == "1"
        return
    qualifies = label == "L1"
    result = f.check(0 if qualifies else 1, owner=label == "L7")
    assert_canaries(result)
    assert result["gaps"] == ("2" if label == "L7" else "1") and result["unresolved_gaps"] == "0"
    assert result["local_links"] == ("1" if qualifies else "0")
    assert result["findings"] == result["unexcepted"] == ("0" if qualifies else "1")
    findings = f.findings()
    expected = [] if qualifies else [
        ["0", "-", "lockfile-origin", oid, "0", "0", introduction, rc.NPM_LOCK]
    ]
    if label == "L7":
        assert result["locations"] == result["dispositioned"] == "1"
        assert copied_path not in f.output
        redacted = ["0", "-", "lockfile-origin", oid, "0", "0", copy_commit]
        [copy_row] = [row for row in findings if row[:7] == redacted]
        assert re.fullmatch(r"\[redacted path [1-9][0-9]*\]", copy_row[7])
        expected.append(copy_row)
    assert sorted(findings) == sorted(expected), f"lockfile locations {findings}, expected {expected}"
    assert target not in f.output
    assert target not in (f.last_run / "private/findings.tsv").read_text()
    diagnostics = (f.last_run / "private/error.log").read_bytes().splitlines()
    origin_logs = [line for line in diagnostics if line.startswith(b"unresolved-lockfile-origins ")]
    assert origin_logs == ([] if qualifies else [f"unresolved-lockfile-origins {oid} count 1".encode()])


@case("S8", "S10", "S21", "S22")
def scanner_policy(f: Fixture, label: str) -> None:
    if label == "S10":
        (f.policy / "release-check-project.toml").write_text(
            '[[rules]]\nid = "invalid-regex"\nregex = "(abc"\n'
        )
        f.check(2, "scanner-exit")
    elif label == "S21":
        rules = tomllib.loads((rc.POLICY / "release-check-project.toml").read_text())["rules"]
        actual = {rule["path"] for rule in rules if "path" in rule}
        assert actual == {pattern for _, pattern in rc.CLASS_PATHS.values()}
        forbidden = (".7z", ".br", ".bz2", ".gz", ".lz4", ".rar", ".s2", ".sz",
                     ".tar", ".xz", ".zip", ".zst", ".zz")
        for name, (path, _) in rc.CLASS_PATHS.items():
            assert [key for key, (_, pattern) in rc.CLASS_PATHS.items() if re.search(pattern, path)] == [name]
            assert not any(token in path for token in forbidden) and not path.endswith((".lz", ".mz"))
        f.check(0)
    elif label == "S22":
        sources = [*(rc.POLICY / name for name in rc.POLICY_FILES), SOURCE, Path(__file__)]
        for source in sources:
            f.write("sources/" + source.name, source.read_bytes())
        f.commit()
        result = f.check(0)
        assert result["findings"] == "0"
        assert_canaries(result)
    else:
        f.write(".gitleaksignore", b"ordinary\n")
        f.write("compose.browser-upgrade-test.yaml", b"another file\n")
        f.commit()
        first, second = set(), set()
        for filename, scope, target in (("seed.txt", "none", "x.txt"),
                                      (".gitleaksignore", "none", "x.txt"),
                                      ("compose.browser-upgrade-test.yaml", "yaml", "x.yaml")):
            oid = f.rev("HEAD:" + filename)
            first.add(f"export1/b/{oid}")
            second.add(f"export2/p/{oid}-{scope}/{target}")
        for number, manifest in ((1, first), (2, second)):
            manifest.update(f"export{number}/c/{commit.decode()}" for commit in f.git("rev-list", "--all").splitlines())
            manifest.update(f"export{number}/n/{index}" for index in range(1, 5))

        def check_manifest(work: Path) -> None:
            for number, expected in ((1, first), (2, second)):
                paths = {path.relative_to(work).as_posix()
                         for path in (work / f"export{number}").rglob("*") if path.is_file()}
                assert paths == expected, "constructed export manifest differs"
                for filename in expected:
                    wrapper = (work / filename).read_bytes()
                    assert wrapper.startswith(rc.PREFIX) and b"release-check-canary-" in wrapper
        f.check(0, hooks=rc.Hooks(before_scan=check_manifest))


def long_case(label: str) -> tuple[str, str, bytes]:
    alphabet = b"qRsTz6789AbCdEfGhJkLmNOp"
    mixed = alphabet * 3
    if label == "S12":
        body = (b"-----" + b"BEGIN PRIVATE" + b" KEY-----\n" + (b"z" * 999 + b"\n") * 60
                + b"-----" + b"END PRIVATE" + b" KEY-----\n")
        rule, path = "private-key", "value.txt"
    elif label == "S13":
        padding = (b"q" * 7_900 + b"\n") * 4
        body = b"curl " + b"q" * 7_900 + b"\n" + padding + b'-H "Authorization: Bearer ' + mixed + b'"\n'
        rule, path = "curl-auth-header", "value.txt"
    elif label in ("S14", "S14b"):
        body = b"kind: " + b"Secret\ndata:\n" + b" " * 56_000 + b"entry: " + mixed + b"\n"
        rule, path = "kubernetes-secret-yaml", "compose.browser-upgrade-test.yaml"
    elif label in ("S15", "S15b"):
        body = b"'secret_" + b"key'" + b" " * 56_000 + b"=> 'sk_" + (mixed[:29]) + b"'\n"
        rule, path = "freemius-secret-key", "value.php"
    elif label == "S16b":
        body = b'<add key="Password"' + b" " * 56_000 + b'value="' + mixed + b'" />\n'
        rule, path = "nuget-config-password", "nuget.config"
    elif label == "S25":
        body = b'curl -u "synthetic:' + mixed + b'"\n'
        rule, path = "curl-auth-user", "value.txt"
    elif label == "S26":
        body = b"ey" + mixed + b".ey" + alphabet * 2_600 + b"." + mixed + b"\n"
        rule, path = "jwt", "value.txt"
    else:
        body = b"ZXlK" + b"aGJHY2lPaU" + mixed + b"\n"
        rule, path = "jwt-base64", "value.txt"
    return rule, path, b"q" * (98_000 - len(body) - 1) + b"\n" + body


@case("S12", "S13", "S14", "S14b", "S15", "S15b", "S16b", "S25", "S26", "S27")
def long_inputs(f: Fixture, label: str) -> None:
    rule, path, content = long_case(label)
    assert len(content) == 98_000
    f.write(path, rc.export_bytes(content)[:50_000][len(rc.PREFIX):])
    f.commit()
    first = f.check(0)
    assert_canaries(first)
    f.write(path, content)
    f.commit()
    f.push("master")
    result = f.check(1)
    assert_canaries(result)
    assert_found(f, rule)


@case("S16a", "S17a", "S17b", "S17c", "S17d", "S18path", "S18ref", "S19a1", "S19a2",
      "S19a3", "S19a4", "S19a5", "S19b", "S19c", "S19d", "S20a", "S20b", "S20c",
      "S20d", "S20e", "S23", "S24")
def rules(f: Fixture, label: str) -> None:
    link_local = b".".join((b"169", b"254", b"97", b"36"))
    home = b"/" + b"home" + b"/" + b"synthetic" + b"/"
    windows = b"C:" + bytes([92]) + bytes([92]).join((b"Users", b"synthetic", b"proj"))
    candidates = {
        "S16a": ("value.tf", b"pass" + b'word = "t2X4dMAhJv"', "hashicorp-tf-password"),
        "S19a1": ("value.txt", PRIVATE_IP, "pp-private-ipv4"),
        "S19a2": ("value.txt", link_local, "pp-link-local-ipv4"),
        "S19a3": ("value.txt", b":".join((b"fd11", b"", b"ab")), "pp-ipv6-private"),
        "S19a4": ("value.txt", home, "pp-home-path"),
        "S19a5": ("value.txt", PRIVATE_EMAIL, "pp-email"),
        "S19d": ("value.txt", windows, "pp-home-path"),
        "S20a": ("value.txt", home.replace(b"synthetic", b"user"), ""),
        "S20b": ("value.txt", windows.replace(b"synthetic", b"name"), ""),
        "S20c": ("value.txt", SYNTHETIC_EMAIL, ""),
        "S20d": ("value.txt", b"identity" + b"@" + b"users.noreply.github.com", ""),
        "S20e": ("value.txt", b"git" + b"@" + b"github.com", ""),
    }
    if label in candidates:
        path, data, rule = candidates[label]
        f.write(path, data)
        f.commit()
        f.check(1 if rule else 0)
        if rule:
            assert_found(f, rule)
    elif label.startswith("S17"):
        data = b"binary\0bytes" if label == "S17c" else b"synthetic text"
        f.write("a/x.p12", data)
        if label == "S17b":
            f.write("b/y.pfx", data)
        commit = f.commit()
        if label == "S17c":
            f.gaps(("binary", f.rev("HEAD:a/x.p12"), commit))
        if label == "S17d":
            first_oid = f.rev("HEAD:a/x.p12")
            f.write("a/x.p12", b"updated synthetic text")
            f.commit()
            assert f.rev("HEAD:a/x.p12") < first_oid, "fixture must reverse the path's object-ID order"
        result = f.check(1)
        assert result["path_rule"] == ("2" if label == "S17b" else "1")
        assert result["gaps"] == ("1" if label == "S17c" else "0")
        assert all(row[2] == "path-rule" and row[4:6] == ["0", "0"] for row in f.findings())
        if label == "S17d":
            assert f.findings()[0][6] == commit, "path-rule location is not its earliest introduction"
    elif label.startswith("S18"):
        if label == "S18path":
            f.write(PRIVATE_IP.decode(), b"ordinary file")
            f.commit()
        else:
            f.git("branch", PRIVATE_IP.decode())
        f.check(1)
        assert [row[2] for row in f.findings()] == [label.removeprefix("S18") + "-name"]
        assert PRIVATE_IP.decode() not in f.output
    elif label in ("S19b", "S19c"):
        rule = "pp-private-ipv4" if label == "S19b" else "pp-link-local-ipv4"
        first = PRIVATE_IP if label == "S19b" else link_local
        second = first[:-1] + b"9"
        for separator in (b" ", b","):
            f.write("value.txt", first + separator + second)
            f.commit()
            if f.remote.exists():
                f.push("master")
            f.exceptions()
            f.check(1)
            rows = [row for row in f.findings() if row[1] == rule and row[3] == f.rev("HEAD:value.txt")]
            assert len(rows) == 2, "both addresses must match"
            early = min(rows, key=lambda row: int(row[5]))
            old = [row for row in f.findings() if row[1] == rule and row[3] != early[3]]
            f.exceptions(*[(row[1], row[3], row[4], row[5]) for row in (*old, early)])
            result = f.check(1)
            assert result["unexcepted"] == "1"
    else:
        if label == "S23":
            f.env["GIT_AUTHOR_EMAIL"] = PRIVATE_EMAIL.decode()
            f.commit("identity")
            result = f.check(0)
            assert result["identity_emails"] == "1"
        else:
            f.commit("author Synthetic <" + PRIVATE_EMAIL.decode() + "> 1234 +0000")
            result = f.check(1)
            assert result["identity_emails"] == "0" and result["unexcepted"] == "1"
            assert PRIVATE_EMAIL.decode() not in f.output


@case("E1", "E2", "E3", "E4", "E5", "E6", "E7")
def exceptions(f: Fixture, label: str) -> None:
    if label in ("E1", "E2"):
        separator = b" " if label == "E1" else b"\n"
        f.write("value.txt", PRIVATE_IP + separator + SECOND_IP)
        f.commit()
        f.check(1)
        assert_found(f, "pp-private-ipv4", 2)
        suppress(f, "pp-private-ipv4")
        result = f.check(1)
        assert result["excepted"] == result["unexcepted"] == "1"
        return
    oid = f.rev("HEAD:seed.txt")
    keys = ["synthetic-rule", oid, "1", "2", "documentation-example"]
    if label == "E3":
        keys.append("extra")
    if label == "E4":
        keys[4] = "unknown-class"
    if label == "E5":
        keys[1] = "z" * 40
    if label == "E6":
        keys[2] = "0"
    rc.write_rows(f.policy / "release-check-exceptions.tsv",
                  [("rule", "object", "line", "column", "class"), keys])
    if label == "E7":
        assert f.check(0)["unused_exceptions"] == "1"
    else:
        f.check(2, "exceptions-format")


@case("T1", "T2", "T3", "T4", "T5", "T6", "T9", "T10space", "T10tab", "T10crlf",
      "T20", "T21a", "T21b", "T21c", "T26", "D1", "D2")
def term_matches(f: Fixture, label: str) -> None:
    f.prepare_remote()
    tag = None
    expected = 1
    occurrences = 1
    if label in ("T1", "T9", "T10space", "T10tab", "T10crlf", "D1", "D2"):
        f.write("a.txt", TERM.upper())
        if label == "T9":
            f.write("b.txt", TERM.upper())
        commit = f.commit()
        f.push("master")
        if label == "T9":
            f.owner(TERM, ("content", 1, f.rev("HEAD:a.txt"), "a.txt", commit))
            occurrences = 2
        else:
            suffix = {"T10space": b" ", "T10tab": b"\t", "T10crlf": b"\r"}.get(label, b"")
            f.owner(TERM + suffix)
    elif label in ("T3", "T4", "T26"):
        name = TERM.decode()
        if label == "T4":
            f.git("branch", f"{name}-a")
            f.git("branch", f"{name}-b")
            f.push(f"refs/heads/{name}-a", f"refs/heads/{name}-b")
            f.owner(TERM, ("ref", 1, f"refs/heads/{name}-a"))
            occurrences = 2
        else:
            f.git("branch", name)
            f.push(f"refs/heads/{name}")
            if label == "T26":
                path = f"refs/heads/{name}"
                leaf = f.object("blob", b"ordinary")
                tree = f.object("tree", blob_entry(b"100644", TERM, leaf))
                tree = f.object("tree", blob_entry(b"40000", b"heads", tree))
                f.tree_commit(blob_entry(b"40000", b"refs", tree))
                f.push("master")
                f.owner(TERM, ("path", 1, path))
                occurrences = 2
            else:
                f.owner()
    elif label == "T2":
        f.write(TERM.decode(), b"ordinary")
        f.commit()
        f.push("master")
        f.owner()
    elif label == "T5":
        f.commit(TERM.decode())
        f.push("master")
        f.owner()
    elif label == "T6":
        f.tag(message=TERM.decode())
        f.push(TAG_REF)
        f.owner()
    elif label == "T20":
        f.env["GIT_AUTHOR_EMAIL"] = (TERM + b"@" + b"example.invalid").decode()
        f.commit(TERM.decode())
        f.push("master")
        occurrences = 2
        f.owner(TERM, ("identity", 1))
    else:
        oid = f.tag()
        tag = CANDIDATE
        occurrences = 2
        term = tag.encode()
        if label == "T21b":
            expected = 0
            f.owner(term, ("tag", 1, oid), ("ref", 1, TAG_REF))
        else:
            f.owner(term, ("tag", 1, oid))
        if label == "T21c":
            f.push(TAG_REF)
    result = f.check(expected, owner=True, tag=tag)
    assert int(result["locations"]) == occurrences, f"term locations differ for {label}"
    assert result["undispositioned"] == str(expected)
    if label.startswith("T21"):
        assert result["published"] == ("yes" if label == "T21c" else "no")
        assert {(row[1], row[5]) for row in f.term_locations()} == {("ref", TAG_REF), ("tag", "-")}
    for serialized in (f.output, f.receipt().read_text()):
        assert TERM.decode() not in serialized.lower(), "synthetic term in public output"
    if label in ("D1", "D2"):
        f.write(TERM.decode(), b"ordinary")
        f.commit()
        f.push("master")
        f.check(1, owner=True)
        assert TERM.decode() not in f.output.lower(), "synthetic path in public output"


@case("T11", "T12", "T13", "T14", "T15", "T16", "T17", "T18", "T19", "T23")
def term_input(f: Fixture, label: str) -> None:
    f.write("value", TERM)
    commit = f.commit()
    f.owner(TERM, ("content", 1, f.rev("HEAD:value"), "value", commit))
    if label == "T11":
        f.terms.write_bytes(b"ab\n")
    elif label == "T12":
        f.terms.write_bytes(TERM + b"\n\n")
    elif label == "T13":
        f.terms.write_bytes(b"")
    elif label == "T14":
        f.terms.chmod(0o644)
    elif label == "T15":
        f.write("terms.txt", f.terms.read_bytes())
        f.commit()
        f.terms = f.repo / "terms.txt"
        f.terms.chmod(0o600)
    elif label == "T16":
        target = f.directory / "target-terms.txt"
        f.terms.rename(target)
        target.chmod(0o644)
        f.terms.symlink_to(target)
    elif label == "T17":
        f.terms.write_bytes(TERM + b"\n" + b"second" + b"\n")
    elif label == "T18":
        f.terms.write_bytes(b"\t" + TERM + b" \r\n")
    elif label == "T19":
        f.dispositions.unlink()
    elif label == "T23":
        f.owner(TERM, ("unexpected", 1))
    reasons = {"T11": "terms-format", "T12": "terms-format", "T13": "terms-empty",
               "T14": "terms-mode", "T15": "terms-worktree", "T16": "terms-mode",
               "T17": "terms-changed", "T18": "none", "T19": "dispositions-missing",
               "T23": "dispositions-format"}
    f.check(0 if label == "T18" else 2, reasons[label], owner=True)
    if label in ("T17", "T19"):
        header = f.last_run / "private/terms-header.txt"
        assert header.stat().st_mode & 0o777 == 0o600
        assert f.term_locations()[0][-1] == "undispositioned"
    assert TERM.decode() not in f.output.lower()


@case("R1", "R2a", "R2b", "R2c", "R2d", "R2e", "R2f", "R2g", "R3", "R4", "R5", "R6",
      "R7", "R8", "R9", "R10", "R12", "R13", "R14", "R15", "R17", "R18", "R19", "R20",
      "R22a", "R22b")
def confirmation(f: Fixture, label: str) -> None:
    if label == "R14":
        f.prepare_remote()
        f.tag()
        f.push(TAG_REF)
        f.commit()
        f.push("master")
        f.git("checkout", "-q", CANDIDATE)
        f.owner()
        result = f.check(0, tag=CANDIDATE, owner=True)
        assert result["published"] == "yes"
        f.confirm(0)
        assert "case published-before-check" in f.confirm(0, stage="post")
        return
    f.ready_to_confirm()
    before = f.approved()
    original = f.receipt().read_text()
    tag_oid = f.rev(TAG_REF)
    if label == "R1":
        f.receipt().write_text(re.sub(rc.CLOCK, "2001-01-01 01:00:00 PST", original))
        f.confirm(2, "receipt-digest", approved=before)
        assert not (f.last_run / "confirm.txt").exists()
    elif label in {"R2a", "R2b", "R2c", "R2d", "R2e", "R2f", "R2g"}:
        replacements = {
            "R2a": ("findings 0 excepted 0 unexcepted 0", "findings 1 excepted 0 unexcepted 1"),
            "R2b": ("findings 0 excepted", "findings 1 excepted"),
            "R2c": ("locations 0 dispositioned 0", "locations 1 dispositioned 0"),
            "R2d": ("names 3 refs 1", "names 3 refs 2"),
            "R2e": (" exports ", " exports 9"),
            "R2f": ("result clean reason none exit 0", "result finding reason none exit 0"),
            "R2g": ("result clean reason none exit 0", "result finding reason none exit 1"),
        }
        old, new = replacements[label]
        assert original.count(old) == 1
        f.receipt().write_text(original.replace(old, new, 1))
        f.confirm(2, "receipt-invariant")
    elif label == "R3":
        altered = original.replace("mode test", "mode production").replace(f.remote.as_uri(), rc.PUBLIC_URL)
        altered = re.sub(r"canaries ([0-9]+) [0-9]+", r"canaries \1 0", altered)
        f.receipt().write_text(altered)
        f.git("tag", "-d", CANDIDATE)
        f.confirm(2, "receipt-invariant", remote=rc.PUBLIC_URL, production=True)
    elif label == "R4":
        f.receipt().write_text(original.replace("mode owner lines 1", "mode none lines 0"))
        f.confirm(2, "receipt-not-release")
    elif label == "R5":
        f.receipt().write_text(original.replace(f"tag {CANDIDATE} object {tag_oid}", "tag none object none"))
        f.confirm(2, "receipt-not-release")
    elif label in ("R6", "R9"):
        ref = "refs/pull/1/head"
        f.git("update-ref", ref, f.rev(), cwd=f.remote)
        if label == "R6":
            snapshot = f.last_run / "private/snapshot.tsv"
            refs = rc.parse_refs(snapshot.read_bytes())
            snapshot.write_bytes(rc.render_refs(refs | {ref: f.rev()}))
        f.confirm(2, "snapshot-hash" if label == "R6" else "snapshot-drift")
    elif label == "R7":
        f.git("tag", "-d", CANDIDATE)
        f.tag(message="different tag object at the same commit")
        f.confirm(2, "local-tag")
    elif label == "R8":
        invocation = call([sys.executable, SOURCE, "confirm", "--run", f.last_run,
                       "--stage", "pre", "--receipt-sha256", before], f.repo, f.env, expected=2)
        assert invocation.stdout == b"incomplete: receipt-not-release\n"
    elif label == "R10":
        (f.last_run / "confirm.txt").write_text(
            f"confirm pre receipt-sha256 {'0' * 64} tag-object {tag_oid} result ok exit 0 time "
            "2001-01-01 01:00:00 PST\n")
        f.confirm(2, "confirm-exists")
    elif label in ("R12", "R13", "R17"):
        f.confirm(0)
        if label == "R12":
            f.tag("other", "competing tag object")
            f.push(f"refs/tags/other:{TAG_REF}")
            f.confirm(2, "readback-tag", stage="post")
        else:
            f.push(TAG_REF)
            if label == "R13":
                f.git("update-ref", "refs/pull/1/head", f.rev(), cwd=f.remote)
                f.confirm(2, "readback-drift", stage="post")
            else:
                f.confirm(0, stage="post")
                f.confirm(2, "confirm-sequence", stage="post")
    elif label == "R15":
        f.push(TAG_REF)
        f.confirm(2, "confirm-sequence", stage="post")
    elif label in ("R18", "R19", "R22a"):
        other = f.directory / "other.git"
        f.git("clone", "-q", "--mirror", f.remote, other)
        if label == "R18":
            f.confirm(2, "remote", remote=other.as_uri())
        elif label == "R19":
            f.confirm(0)
            f.push(TAG_REF, remote=other)
            with patch.dict(os.environ, rewrite_env(f, other)):
                f.confirm(2, "readback-tag", stage="post")
        else:
            moved = f.tag("other", "same tag name at a different object")
            f.push("refs/tags/other", remote=other)
            f.git("update-ref", TAG_REF, moved, cwd=other)
            with patch.dict(os.environ, {"GIT_DIR": str(other)}):
                f.confirm(0)
    elif label == "R20":
        altered = original.replace("findings 0 excepted 0 unexcepted 0", "findings 1 excepted 0 unexcepted 1")
        f.receipt().write_text(altered.replace("result clean reason none exit 0", "result finding reason none exit 1"))
        f.confirm(2, "receipt-not-release")
    else:
        committed = f.rev()
        f.write("different-tree", b"replacement commit bytes")
        replacement = f.commit()
        assert f.rev(committed + "^{tree}") != f.rev(replacement + "^{tree}")
        f.git("replace", committed, replacement)
        f.confirm(0)


def push_source() -> str:
    document = (ROOT / "docs/ENGINEERING.md").read_text()
    section = document.split("### Publish the approved tag\n", 1)[1]
    return section.split("```sh\n", 1)[1].split("\n```", 1)[0]


def confirmed_script(f: Fixture, source: str, approved: str, *, override: str = "") -> str:
    shim = f.directory / "confirm-shim.py"
    shim.write_text(
        "import sys\nfrom pathlib import Path\nfrom scripts import release_check as rc\n"
        "stage = sys.argv[1]\n"
        f"run = Path({str(f.last_run)!r})\n"
        f"remote = {f.remote.as_uri()!r}\n"
        f"{override}\n"
        f"with Path({str(f.directory / 'confirm-remotes')!r}).open('a') as log:\n"
        "    print(remote, file=log)\n"
        f"raise SystemExit(rc.confirm(run, {approved!r}, stage, remote=remote, production=False,"
        f"checkout=Path({str(f.repo)!r})))\n"
    )
    prefix = (f"confirm_stage() {{ PYTHONPATH={shlex.quote(str(ROOT))} "
              f"{shlex.quote(sys.executable)} {shlex.quote(str(shim))} \"$1\"; }}\n")
    return prefix + re.sub(
        r"(?m)^perl .* confirm --stage (pre|post) .*$", r"confirm_stage \1", source,
    )


def read_confirm_remotes(f: Fixture) -> list[str]:
    return (f.directory / "confirm-remotes").read_text().splitlines()


def configure_recorder(f: Fixture, *, ready: Path | None = None) -> dict[str, str]:
    real_git = shutil.which("git")
    assert real_git
    bin_dir = f.directory / "bin"
    bin_dir.mkdir(exist_ok=True)
    executable = bin_dir / "git"
    log = f.directory / "git-calls"
    executable.write_text(f"""#!{sys.executable}
import os
import signal
import sys

args = sys.argv[1:]
index, repo = 0, '-'
while index < len(args) and args[index] in ('-c', '-C'):
    if args[index] == '-C':
        repo = args[index + 1]
    index += 2
command = args[index] if index < len(args) else '-'
with open({str(log)!r}, 'a') as log:
    print(command, repo, sep='\\t', file=log)
ready = {str(ready) if ready else ''!r}
if ready and command == 'push':
    with open(ready, 'w') as event:
        print('ready', file=event)
    signal.pause()
os.execv({real_git!r}, [{real_git!r}, *args])
""")
    executable.chmod(0o700)
    return {**f.env, "PATH": f"{bin_dir}:{f.env['PATH']}"}


def recorder_pushes(f: Fixture) -> list[Path]:
    return [Path(line.split("\t", 1)[1]) for line in
            (f.directory / "git-calls").read_text().splitlines() if line.startswith("push\t")]


def add_after(script: str, marker: str, insertion: str) -> str:
    lines = script.splitlines()
    indices = [i for i, line in enumerate(lines) if marker in line]
    assert len(indices) == 1, f"render point {marker} occurs {len(indices)} times"
    lines.insert(indices[0] + 1, insertion)
    return "\n".join(lines) + "\n"


def render_push(f: Fixture, *, production_dest: bool = False) -> str:
    script = re.sub(r"(?m)^checkout=.*$", "checkout=" + shlex.quote(str(f.repo)), push_source())
    if not production_dest:
        script = re.sub(r"(?m)^dest=.*$", "dest=" + shlex.quote(f.remote.as_uri()), script)
    return script


def execute_push(f: Fixture, script: str, env: dict[str, str], expected: int) -> bytes:
    result = call(["zsh", "-c", script], f.repo, env, expected=expected)
    remotes = read_confirm_remotes(f)
    assert remotes and set(remotes) == {f.remote.as_uri()}
    return result.stdout + result.stderr


def remote_refs(f: Fixture, remote: Path | None = None) -> rc.RefListing:
    raw = f.git("for-each-ref", "--format=%(objectname)%09%(refname)", cwd=remote or f.remote)
    return rc.parse_refs(raw + b"\n") if raw else {}


@case("R11", "R16a", "R16b", "R21", "P1", "P2a", "P2b", "P3", "P4", "P4b",
      "P5", "P6", "P7", "P8", "P9a", "P9b", "P10")
def documented_push(f: Fixture, label: str) -> None:
    f.ready_to_confirm()
    original = f.receipt().read_bytes()
    approved = f.approved()
    prior = remote_refs(f)
    oid = f.rev(TAG_REF)
    script = render_push(f, production_dest=label == "P6")
    override = ""
    if label == "R21":
        alternate = "v4.5.6"
        alternate_oid = f.tag(alternate)
        f.receipt().write_bytes(original.replace(CANDIDATE.encode(), alternate.encode()).replace(
            oid.encode(), alternate_oid.encode()))
        override = f"if stage == 'pre': rc.write_record(run / 'receipt.txt', {original!r})"
    if label in ("P4", "P4b"):
        pre_actions = ('git -C "$checkout" tag -d "$version" && '
                       'git -C "$checkout" tag -a "$version" -m moved')
        script = add_after(script, "tag_object=${handoff##* }", pre_actions)
    if label in ("P5", "P9a"):
        alternate_oid = f.tag("other", "competing tag")
        fixture_git = shutil.which("git")
        assert fixture_git
        fixture_remote = shlex.quote(f.remote.as_uri())
        script = add_after(
            script, "tag_object=${handoff##* }",
            f'{shlex.quote(fixture_git)} -C "$checkout" push -q {fixture_remote} '
            '"refs/tags/other:refs/tags/${version}"',
        )
        prior[TAG_REF] = alternate_oid
    other = f.directory / "rewrite.git"
    if label in ("P1", "P2a", "P3", "P6", "P7", "P10"):
        other.mkdir()
        f.git("init", "-q", "--bare", "--template=", cwd=other)
    env = configure_recorder(f)
    env.update(RUN=str(f.last_run), RECEIPT_SHA256=approved)
    if label in ("P1", "P2a", "P3"):
        rewrite = rewrite_env(f, other)
        if label == "P1":
            f.git("config", "--unset", f"url.{other.as_uri()}.insteadOf")
            env.update({key: value for key, value in rewrite.items() if not key.startswith("GIT_")})
        else:
            f.git("config", "--local", f"url.{other.as_uri()}.pushInsteadOf", f.remote.as_uri())
            if label == "P3":
                env.update({
                    "GIT_DIR": str(f.repo / ".git"), "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": f"url.{other.as_uri()}.pushInsteadOf",
                    "GIT_CONFIG_VALUE_0": f.remote.as_uri(),
                })
    if label == "P2b":
        f.tag("extra")
        script = add_after(
            script, "fetch -q --no-tags",
            'isolated -C "$push_dir/push.git" config push.followTags true\n'
            'isolated -C "$push_dir/push.git" fetch -q --no-tags "$checkout" refs/tags/extra:refs/tags/extra',
        )
    if label == "P6":
        target = "ssh://" + "synthalias/simonliu99/portsnplugs.git"
        env.update({
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{target}.insteadOf",
            "GIT_CONFIG_VALUE_0": rc.PUBLIC_URL, "GIT_SSH_COMMAND": str(f.directory / "ssh-recorder"),
        })
        (f.home / ".gitconfig").write_text(f'[url "{target}"]\n\tinsteadOf = {rc.PUBLIC_URL}\n')
        recorder = f.directory / "ssh-recorder"
        invoked = f.directory / "ssh-invoked"
        recorder.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(invoked))}\nexit 1\n")
        recorder.chmod(0o700)
        script = re.sub(r"(?m)^isolated .* push .*$", "echo push-reached", script)
        script = re.sub(
            r"(?m)^(?:perl .* confirm --stage post .*|cat .+confirm\.txt.*)\n?", "", script)
    if label in ("P7", "P10"):
        wrong = other.as_uri() if label == "P7" else (
            "https://" + "synthuser" + ":" + "synthmarker" + "@" + "synthhost.invalid/x.git"
        )
        script = add_after(script, "remote add public", (
            'isolated -C "$push_dir/push.git" config '
            + shlex.quote(f"url.{wrong}.pushInsteadOf") + ' "$dest"'
        ))
    if label == "P8":
        script = script.replace('env -i HOME=', 'env -i GIT_CONFIG_PARAMETERS="\'synthetic.flag=1\'" HOME=')
    script = confirmed_script(f, script, approved, override=override)
    if label in ("R16a", "R16b"):
        interrupted = script.split("\nconfirm_stage post")[0]
        execute_push(f, interrupted, env, 0)
        assert remote_refs(f) == prior | {TAG_REF: oid}
    if label == "P9b":
        from signal import SIGTERM
        mark = f.directory / "push-ready"
        os.mkfifo(mark, 0o600)
        waiter = configure_recorder(f, ready=mark)["PATH"]
        interrupted_env = {**env, "PATH": waiter}
        async_call = ["zsh", "-c", script]
        result, _, _ = wait_then_signal(async_call, f.repo, interrupted_env, mark, SIGTERM)
        assert result == 2, f"interrupted push exited {result}"
        assert remote_refs(f) == prior
        interrupted_paths = recorder_pushes(f)
        assert len(interrupted_paths) == 1 and not interrupted_paths[0].exists()
        configure_recorder(f)
        execute_push(f, script, env, 0)
        paths = recorder_pushes(f)
        assert len(paths) == 2 and paths[0] != paths[1] and not paths[1].exists()
        assert remote_refs(f) == prior | {TAG_REF: oid}
        return
    expected = 2 if label in ("P4", "P4b", "P7", "P8", "P10") else (
        1 if label in ("P5", "P9a") else 0
    )
    output = execute_push(f, script, env, expected)
    attempts = recorder_pushes(f)
    if label == "P6":
        assert b"push-reached" in output and not attempts and not invoked.exists()
        assert remote_refs(f) == prior
    elif label in ("P4", "P4b", "P7", "P8", "P10"):
        diagnostic = {
            "P4": b"local tag differs from the receipt", "P4b": b"local tag differs from the receipt",
            "P7": b"push endpoint differs from the public repository",
            "P8": b"push config has a non-local scope",
            "P10": b"push endpoint differs from the public repository",
        }[label]
        assert output.splitlines()[-1] == diagnostic and not attempts
        assert remote_refs(f) == prior
        if label == "P10":
            assert all(marker not in output for marker in (b"synthuser", b"synthmarker", b"synthhost"))
        if label == "P7":
            assert str(other).encode() not in output and not remote_refs(f, other)
    elif label in ("P5", "P9a"):
        assert remote_refs(f) == prior and attempts, "conflicting destination tag changed"
        if label == "P9a":
            assert not attempts[-1].exists(), "failed push repository retained"
    else:
        assert remote_refs(f) == prior | {TAG_REF: oid}, "destination tag differs from the approved object"
        lines = (f.last_run / "confirm.txt").read_text().splitlines()
        assert len(lines) == 2 and "case fresh" in lines[-1]
        if other.exists():
            assert not remote_refs(f, other)


@case("D3e")
def git_input_transport(f: Fixture, label: str) -> None:
    payload = bytes(range(256)) * 512 + b"\0partial last line"
    output = b"o" * (128 * 1024)
    source = """\
import hashlib, os, stat, sys
mode = os.fstat(0).st_mode
print(f"regular={stat.S_ISREG(mode)} mode={stat.S_IMODE(mode):o}", flush=True)
if not stat.S_ISREG(mode):
    raise SystemExit(7)
sys.stdout.buffer.write(b"o" * (128 * 1024))
sys.stdout.buffer.write(hashlib.sha256(sys.stdin.buffer.read()).hexdigest().encode() + b"\\n")
print("synthetic child stderr", file=sys.stderr)
"""
    with (f.directory / "transport.log").open("w+b", buffering=0) as log:
        with rc.sessions(f.work_root, log) as session:
            status, stdout = session.run((sys.executable, "-c", source), data=payload)
        transport, _, body = stdout.partition(b"\n")
        assert transport == b"regular=True mode=600", "buffered Git stdin must be a private regular file"
        expected = output + rc.digest(payload).encode() + b"\n"
        assert status == 0 and body == expected, "child did not return full output through EOF"
        log.seek(0)
        assert log.read() == b"synthetic child stderr\n" + stdout
    assert not any(f.work_root.iterdir())
    f.check(0)
    assert ("coverage commits 1 tags 0 trees 1 blobs 1 introductions 1 merge-introductions 0 "
            "names 2 refs 1 exports 8 gaps 0 local-links 0 unresolved-gaps 0\n") in f.output


@case("D3f", "D3g")
def git_input_failure(f: Fixture, label: str) -> None:
    f.prepare_remote()
    run = f.new_run()
    original = subprocess.Popen
    temporary_file = tempfile.TemporaryFile
    opened: list[io.BufferedRandom] = []
    launched: list[subprocess.Popen[bytes]] = []

    def open_input(*, mode: str, dir: Path) -> io.BufferedRandom:
        assert mode == "w+b" and dir.parent == f.work_root
        stream = temporary_file(mode="w+b", dir=dir)
        opened.append(stream)
        return stream

    def start(args: Sequence[str | Path], **kwargs: Any) -> subprocess.Popen[bytes]:
        if args[:3] != ("git", "cat-file", "--batch-check=%(objectname) %(objecttype)"):
            return original(args, **kwargs)
        if label == "D3g":
            return original((f.directory / "missing-git",), **kwargs)
        child: subprocess.Popen[bytes] = original((sys.executable, "-c", (
            "import sys; assert sys.stdin.buffer.read(); "
            "print('synthetic Git refusal', file=sys.stderr); raise SystemExit(7)"
        )), **kwargs)
        launched.append(child)
        return child

    out = io.StringIO()
    with (patch.object(tempfile, "TemporaryFile", side_effect=open_input),
          patch.object(subprocess, "Popen", side_effect=start), redirect_stdout(out)):
        status = rc.run_check(run, checkout=f.repo, remote=f.remote.as_uri(), production=False,
                              scanner=f.scanner, work_root=f.work_root, policy=f.policy)
    reason = "internal" if label == "D3g" else "missing-object"
    receipt = rc.parse_receipt(f.receipt().read_bytes(), "receipt-format")
    assert status == 2 and (receipt["result"], receipt["reason"]) == ("incomplete", reason), out.getvalue()
    assert out.getvalue().splitlines()[-1] == f"incomplete: {reason}"
    assert len(opened) == 1 and opened[0].closed, "failed Git input file remained open"
    assert not any(f.work_root.iterdir())
    log = (run / "private/error.log").read_bytes()
    if label == "D3g":
        assert b"FileNotFoundError" in log and b"missing-git" in log
    else:
        assert len(launched) == 1 and launched[0].returncode == 7
        assert b"synthetic Git refusal\n" in log and "synthetic Git refusal" not in out.getvalue()


def wait_then_signal(args: Sequence[str | Path], cwd: Path, env: dict[str, str], event: Path,
                     signum: int, *, group: bool = True) -> tuple[int, bytes, bytes]:
    import select
    import signal

    read_fd = os.open(event, os.O_RDWR | os.O_NONBLOCK)
    try:
        with subprocess.Popen(args, cwd=cwd, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True) as child:
            try:
                ready, _, _ = select.select([read_fd], [], [], 30)
                assert ready and os.read(read_fd, 80) == b"ready\n", "child never reached readiness"
                if group:
                    os.killpg(child.pid, signum)
                else:
                    child.send_signal(signum)
                out, err = child.communicate(timeout=60)
                return child.returncode, out, err
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
    finally:
        os.close(read_fd)


@case("D3b", "D3c", "D3h")
def checker_interruption(f: Fixture, label: str) -> None:
    import signal

    f.prepare_remote()
    event = f.directory / "scanner-ready"
    os.mkfifo(event, 0o600)
    pid = f.directory / "scanner-group"
    scanner = f.directory / "waiting-scanner"
    header = f"""#!{sys.executable}
import os
from pathlib import Path
import signal
import sys
"""
    waiting = f"""\
Path({str(pid)!r}).write_text(str(os.getpgrp()))
with open({str(event)!r}, 'w') as ready:
    print("ready", file=ready)
signal.pause()
"""
    scanner.write_text(header + f"""\
if sys.argv[1:] == ["version"]:
    print({rc.VERSION!r})
    raise SystemExit(0)
""" + waiting)
    scanner.chmod(0o700)
    run = f.new_run()
    env = {**f.env, "PYTHONPATH": str(ROOT)}
    prefix = "from pathlib import Path\nfrom scripts import release_check as rc\n"
    check = (
        f"rc.run_check(Path({str(run)!r}), checkout=Path({str(f.repo)!r}),"
        f"remote={f.remote.as_uri()!r}, production=False, scanner=Path({str(scanner)!r}),"
        f"work_root=Path({str(f.work_root)!r}), policy=Path({str(f.policy)!r}))"
    )
    source = prefix + f"raise SystemExit({check})"
    if label == "D3h":
        git = shutil.which("git", path=env["PATH"])
        assert git is not None
        wrapper = f.directory / "git"
        wrapper.write_text(header + f"""\
if sys.argv[1:3] != ["cat-file", "--batch-check=%(objectname) %(objecttype)"]:
    os.execv({git!r}, [{git!r}, *sys.argv[1:]])
assert sys.stdin.buffer.read(), "Git inventory input was empty"
""" + waiting)
        wrapper.chmod(0o700)
        env["PATH"] = f"{f.directory}{os.pathsep}{env['PATH']}"
        source = prefix + f"""\
import tempfile
from unittest.mock import patch
opened = []
temporary_file = tempfile.TemporaryFile
def remember_input(**kwargs):
    stream = temporary_file(**kwargs)
    opened.append(stream)
    return stream
with patch.object(tempfile, "TemporaryFile", side_effect=remember_input):
    status = {check}
assert len(opened) == 1 and opened[0].closed, "interrupted Git input file remained open"
raise SystemExit(status)
"""
    bound = ["perl", "-e", 'alarm shift; exec @ARGV or die "exec: $!"', "600"]
    args = [*bound, sys.executable, "-c", source] if label == "D3c" else [sys.executable, "-c", source]
    sig = signal.SIGALRM if label == "D3c" else signal.SIGTERM
    try:
        result, out, err = wait_then_signal(args, f.repo, env, event, sig, group=False)
        assert result == 2 and out.endswith(b"incomplete: interrupted\n"), err.decode()
        assert not any(f.work_root.iterdir()), "interrupted work directory was retained"
        try:
            os.killpg(int(pid.read_text()), 0)
        except ProcessLookupError:
            pass
        else:
            if label == "D3h":
                raise AssertionError("interrupted Git group still exists")
            raise AssertionError("interrupted scanner group still exists")
    finally:
        if pid.exists():
            try:
                os.killpg(int(pid.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass



@case("D3d")
def interrupt_during_launch(f: Fixture, label: str) -> None:
    scanner = f.directory / "scanner-launched"
    scanner.write_text(
        f"#!{sys.executable}\n"
        "import signal, sys\n"
        "if sys.argv[1:] == ['version']:\n"
        f"    print({rc.VERSION!r})\n"
        "    raise SystemExit(0)\n"
        "signal.pause()\n"
    )
    scanner.chmod(0o700)
    original = subprocess.Popen
    launched: list[subprocess.Popen[bytes]] = []

    def start(args: Sequence[str | Path], **kwargs: Any) -> subprocess.Popen[bytes]:
        child: subprocess.Popen[bytes] = original(args, **kwargs)
        if args[0] == scanner and args[1] == "dir":
            launched.append(child)
            signal.raise_signal(signal.SIGTERM)
        return child

    try:
        with patch.object(subprocess, "Popen", side_effect=start):
            f.check(2, "interrupted", scanner=scanner)
        assert len(launched) == 1, "test did not interrupt the scanner launch"
        assert launched[0].returncode is not None, "scanner launched during interruption was not reaped"
        assert not any(f.work_root.iterdir()), "interrupted work directory was retained"
    finally:
        for child in launched:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--case", action="append", choices=tuple(CASES))
    parser.add_argument("--scanner-archive", type=Path,
                        default=os.environ.get("PORTSNPLUGS_GITLEAKS_ARCHIVE"))
    args = parser.parse_args()
    run = args.run.resolve()
    run.mkdir(mode=0o700)
    scanner = run / "gitleaks"
    archive = Path(args.scanner_archive) if args.scanner_archive else rc.cached_archive()
    try:
        rc.install_scanner(archive, scanner, rc.archive_pin()[1])
    except rc.Refusal as error:
        print(f"release-check scanner: {error}")
        return 2
    failed = 0
    selected = args.case or sorted(CASES)
    for name in selected:
        try:
            CASES[name](Fixture(run / name, scanner, archive), name)
        except Exception:
            failed += 1
            print(f"FAIL {name}", flush=True)
            (run / name / "failure.txt").write_text(traceback.format_exc())
            print(traceback.format_exc().splitlines()[-1], flush=True)
        else:
            print(f"PASS {name}", flush=True)
    print(f"release-check cases: {len(selected) - failed} passed, {failed} failed", flush=True)
    return int(failed > 0)


if __name__ == "__main__":
    raise SystemExit(main())
