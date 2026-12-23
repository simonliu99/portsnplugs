import os
import subprocess
import sys
from hashlib import sha1
from pathlib import Path

import pytest

from scripts import check_file_sizes as sizes
from scripts import release_check as rc
from scripts import sequence_evidence as evidence

ROOT = Path(__file__).resolve().parents[2]
FITS = b"x" * (rc.MAX_EXPORT - len(rc.export_bytes(b"")) - 1) + b"\n"
LARGE = {name: name.encode() + FITS for name in "abcdef"}
type Files = dict[str, bytes | None]
HISTORY: list[tuple[str, list[str], Files]] = [
    ("first", [], {"fits": FITS, "notes": LARGE["a"]}),
    ("side", ["first"], {"side": LARGE["b"]}),
    ("copied", ["first"], {"copy": LARGE["a"]}),
    ("removed", ["copied"], {"notes": None}),
    ("restored", ["removed"], {"notes": LARGE["a"]}),
    ("inherited", ["restored", "side"], {"side": LARGE["b"]}),
    ("changed", ["inherited", "side"], {"side": LARGE["c"]}),
    ("replaced", ["changed"], {"old": FITS[:-1] + b"x"}),
    ("shortened", ["replaced"], {"old": b"short\n"}),
    ("locked", ["shortened"], {rc.NPM_LOCK: LARGE["d"]}),
    ("lock-copied", ["locked"], {"z-copy.json": LARGE["d"]}),
    ("both", ["lock-copied"], {rc.NPM_LOCK: LARGE["e"], "a-copy.json": LARGE["e"]}),
    ("unrelated", ["both"], {"seed": b"seed\n"}),
]
REFUSED = {("copy", "copied"), ("notes", "restored"), ("side", "changed"), ("old", "replaced"),
           ("z-copy.json", "lock-copied"), ("a-copy.json", "both")}


class Repo:
    def __init__(self, directory: Path) -> None:
        self.root = directory / "repo"
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update(HOME=str(directory), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "--quiet", "--bare", "--template=", "--initial-branch=main", str(self.root), cwd=directory)
        stream, marks = b"", directory / "marks"
        numbers = {name: number for number, (name, _, _) in enumerate(HISTORY, 1)}
        for name, parents, files in HISTORY:
            stream += f"commit refs/heads/main\nmark :{numbers[name]}\n".encode()
            stream += b"committer Sizes <sizes@example.invalid> 0 +0000\ndata 0\n"
            for keyword, parent in zip(("from", "merge"), parents, strict=False):
                stream += f"{keyword} :{numbers[parent]}\n".encode()
            for path, data in files.items():
                stream += (f"D {path}\n".encode() if data is None else
                           f"M 100644 inline {path}\ndata {len(data)}\n".encode() + data + b"\n")
        self.git("fast-import", "--quiet", "--force", f"--export-marks={marks}", cwd=self.root, data=stream)
        oids = dict(line.split() for line in marks.read_text().splitlines())
        self.commits = {name: oids[f":{number}"] for name, number in numbers.items()}

    def git(self, *args: str, cwd: Path, data: bytes = b"") -> bytes:
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, input=data, check=True,
                              capture_output=True, timeout=60).stdout


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> Repo:
    return Repo(tmp_path_factory.mktemp("sizes"))


def gap_file(directory: Path, *rows: tuple[bytes, str]) -> Path:
    path = directory / "gaps.tsv"
    path.write_text("kind\tobject\tcommit\tissue\n" + "".join(
        f"oversize\t{blob_id(data)}\t{commit}\t#1\n" for data, commit in rows))
    return path


def blob_id(data: bytes) -> str:
    return sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def test_each_uncovered_introduction_is_refused(
    repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    commits = repo.commits
    gaps = gap_file(tmp_path, (LARGE["a"], commits["first"]), (LARGE["b"], commits["side"]),
                    (FITS[:-1] + b"x", "-"), (LARGE["c"], commits["inherited"]))
    assert sizes.main(repo.root, gaps) == 1
    *lines, summary = capsys.readouterr().out.splitlines()
    contents = {(path, name): data for name, _, files in HISTORY for path, data in files.items() if data is not None}

    def line(path: str, name: str, outcome: str) -> str:
        data = contents[path, name]
        return f"{path}: {len(data):,} bytes, object {blob_id(data)}, commit {commits[name]}, {outcome}"

    expected = {line(path, name, f"over the release check's {rc.MAX_EXPORT:,}-byte limit") for path, name in REFUSED}
    expected.add(line(rc.NPM_LOCK, "locked", "needs an oversize gap row before a release"))
    assert sorted(lines) == sorted(expected)
    assert summary == f"Checked 9 file versions, {len(REFUSED)} refused"


def test_exact_rows_clear_every_introduction(
    repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    data = {(name, path): data for name, _, files in HISTORY for path, data in files.items() if data is not None}
    rows = {(data[name, path], repo.commits[name]) for path, name in REFUSED}
    rows |= {(LARGE["a"], repo.commits["first"]), (LARGE["b"], repo.commits["side"]), (LARGE["d"], repo.commits["locked"])}
    assert sizes.main(repo.root, gap_file(tmp_path, *rows)) == 0
    assert capsys.readouterr().out == "Checked 9 file versions, 0 refused\n"


def test_limit_comes_from_the_release_check(
    repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rc, "MAX_EXPORT", rc.MAX_EXPORT + 1)
    assert sizes.main(repo.root, gap_file(tmp_path)) == 0
    assert capsys.readouterr().out == "Checked 9 file versions, 0 refused\n"


def test_shallow_clone_is_not_a_new_file(
    repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    repo.git("clone", "--quiet", "--bare", "--depth=1", repo.root.as_uri(), "shallow", cwd=tmp_path)
    assert sizes.main(tmp_path / "shallow", gap_file(tmp_path)) == 1
    assert capsys.readouterr().out == (
        "The release check cannot read this history: shallow, run git fetch --unshallow first\n")


def test_portable_and_full_runs_include_the_check() -> None:
    for case in ("portable-checks", "full"):
        assert evidence.sequence_phases(case).count("file-sizes") == 1


@pytest.mark.parametrize(("types", "expected"), [
    ("/**\n * Uses `code`\n */\nexport interface A {\n    /** @example `x` */\n        b: string;\n}\n",
     "/**\n * Uses `code`\n */\nexport interface A {\n\t/** @example `x` */\n\t\tb: string;\n}\n"),
    ("type A = `a\n    b`;\n", None),
    ('type A = "a\\\n    b";\n', None),
], ids=["tabs", "template-literal", "continued-string"])
def test_generated_types_indentation(tmp_path: Path, types: str, expected: str | None) -> None:
    generator = tmp_path / "web/node_modules/.bin/openapi-typescript"
    generator.parent.mkdir(parents=True)
    generator.write_text(f"#!/bin/sh\nexec '{sys.executable}' -c 'import sys; open(sys.argv[3], \"w\").write(open(\"types\").read())' \"$@\"\n")
    python = tmp_path / "python"
    python.write_text("#!/bin/sh\necho '{}'\n")
    for program in (generator, python):
        program.chmod(0o755)
    (tmp_path / "types").write_text(types)
    result = subprocess.run([ROOT / "scripts/generate-api-types", python, tmp_path], cwd=tmp_path,
                            capture_output=True, text=True, timeout=60)
    if expected is None:
        assert result.returncode != 0
        assert "multiline literal at line 1" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert (tmp_path / "api.generated.ts").read_text() == expected
