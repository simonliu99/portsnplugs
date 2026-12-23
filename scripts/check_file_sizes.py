"""Find committed files that the release check would refuse as oversize."""

import io
import os
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

from scripts import release_check as rc


def uncovered(root: Path, gaps: rc.Gaps) -> tuple[int, list[tuple[str, int, str, str]]]:
    with open(os.devnull, "wb") as log, rc.sessions(None, log) as session:
        shallow, objects, head = session.git(
            "rev-parse", "--is-shallow-repository", "--path-format=absolute", "--git-path", "objects", "HEAD",
            cwd=root, reason="checkout").decode().splitlines()
        rc.require(shallow == "false", "shallow")
        copy = session.work / "history.git"
        session.git("init", "--quiet", "--bare", "--template=", copy, reason="clone")
        (copy / "objects/info/alternates").write_text(f"{objects}\n")
        session.git("update-ref", "refs/heads/checked", head, cwd=copy, reason="clone")
        history = rc.read_history(session, copy, {}, "none", "none", b"", rc.parse_diff)
        large = {kind: {oid: data for oid, data in contents.items() if len(data) > rc.MAX_EXPORT // 2}
                 for kind, contents in history.objects.items()}
        coverage: Counter[str] = Counter()
        report = io.BytesIO()
        try:
            rc.exports_for_history(session.work, replace(history, objects=large, names=[], lockfiles=set()),
                                   gaps, coverage, report)
        except rc.Refusal:
            if not coverage["unresolved-gaps"]:
                raise
    rows = [line.split() for line in report.getvalue().decode().splitlines() if line.startswith("unresolved-gap ")]
    rc.require(len(rows) == coverage["unresolved-gaps"], "internal")
    found: list[tuple[str, int, str, str]] = []
    for _, reason, oid, commit in rows:
        if reason == "oversize":
            kind = next(kind for kind, contents in large.items() if oid in contents)
            names = {name for introduction, name in history.introductions.blobs.get(oid, []) if introduction == commit}
            names = names - {rc.NPM_LOCK} or names or {f"{kind} object"}
            found.extend((name, len(large[kind][oid]), oid, commit) for name in names)
    return len(history.objects["blob"]), sorted(found)


def main(root: Path, gaps: Path) -> int:
    try:
        checked, found = uncovered(root, rc.read_gaps(gaps.read_bytes()))
    except rc.Refusal as error:
        hint = ", run git fetch --unshallow first" if str(error) == "shallow" else ""
        print(f"The release check cannot read this history: {error}{hint}")
        return 1
    refused = 0
    for name, size, oid, commit in found:
        reminder = name == rc.NPM_LOCK
        refused += not reminder
        print(f"{name}: {size:,} bytes, object {oid}, commit {commit}, "
              + ("needs an oversize gap row before a release" if reminder
                 else f"over the release check's {rc.MAX_EXPORT:,}-byte limit"))
    print(f"Checked {checked} file versions, {refused} refused")
    return int(refused > 0)


if __name__ == "__main__":
    sys.exit(main(Path.cwd(), rc.POLICY / "release-check-gaps.tsv"))
