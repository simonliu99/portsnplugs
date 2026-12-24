#!/bin/bash
set -u
here=$(cd "$(dirname "$0")" && pwd)
checkout=$(git rev-parse --show-toplevel)
head=$(cat "$here/head")
wrong=$(cat "$here/wrong")
out="${RUN_QUEUE_OUT:?probe needs RUN_QUEUE_OUT}/probe"
mkdir -p "$out" || exit 2
printf 'revision %s tree %s\n' "$head" "$(git rev-parse "$head^{tree}")" | tee "$out/summary.txt"
work=$(mktemp -d "${TMPDIR:-/tmp}/source-proof.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT
tag=v9999.0.0
failed=0

python3.13 -m venv "$work/venv" >"$out/setup.log" 2>&1 &&
    "$work/venv/bin/python" -m pip install --no-deps -r hub/requirements-dev.lock >>"$out/setup.log" 2>&1 || exit 2

prepare() {
    git clone -q --no-hardlinks "$checkout" "$work/$1" && git -C "$work/$1" checkout -q --detach "$2"
}

tagged() {
    git -C "$work/$1" -c user.name=Example -c user.email=example@example.test tag -a "$tag" -m "$tag" &&
    (cd "$work/$1" && "$work/venv/bin/python" -B - "$work/$1-job" "$2" <<'PY'
import subprocess
import sys
from pathlib import Path
from hub.tests.test_release_source import sequence_job
commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
sequence_job(Path(sys.argv[1]), commit, sys.argv[2])
PY
    )
}

check() {
    local name=$1 expected=$2 text=$3 rc start=$SECONDS
    (cd "$work/$name" && exec python3.13 -B -m scripts.check_release_source release --tag "$tag" \
        --sequence "$work/$name-job" --run "$work/$name-run") >"$out/$name.log" 2>&1
    rc=$?
    if [[ "$rc" == "$expected" ]] && grep -qF -- "$text" "$out/$name.log"; then
        printf '%s exit=%s expected=%s wall=%ss ok\n' "$name" "$rc" "$expected" "$((SECONDS - start))" | tee -a "$out/summary.txt"
    else
        printf '%s exit=%s expected=%s wall=%ss WRONG\n' "$name" "$rc" "$expected" "$((SECONDS - start))" | tee -a "$out/summary.txt"
        failed=1
    fi
    tail -n 3 "$out/$name.log"
    if [[ -f "$work/$name-run/source-readiness.json" ]]; then
        cp "$work/$name-run/source-readiness.json" "$out/$name-readiness.json"
        [[ "$expected" == 0 ]] || { printf '%s left a readiness file\n' "$name" | tee -a "$out/summary.txt"; failed=1; }
    elif [[ "$expected" == 0 ]]; then
        printf '%s left no readiness file\n' "$name" | tee -a "$out/summary.txt"
        failed=1
    fi
}

tree=$(git rev-parse "$head^{tree}")
prepare another-tree "$head" && tagged another-tree "$(printf '0%.0s' {1..40})" || exit 2
check another-tree 1 "refused: no passing full sequence for tree $tree"

prepare unpublished "$head" &&
    git -C "$work/unpublished" -c user.name=Example -c user.email=example@example.test commit -q --allow-empty -m unpublished &&
    tagged unpublished "$tree" || exit 2
check unpublished 2 'cannot read the project archive: '

prepare candidate "$head" && tagged candidate "$tree" || exit 2
check candidate 0 'components verified from'

prepare wrong-row "$wrong" && tagged wrong-row "$(git rev-parse "$wrong^{tree}")" || exit 2
check wrong-row 1 "refused: deploy/licenses/release-sources.json differs from this generation at $(cat "$here/wrong-key")"

printf 'result %s\n' "$([[ "$failed" == 0 ]] && printf PASS || printf FAIL)" | tee -a "$out/summary.txt"
exit "$failed"
