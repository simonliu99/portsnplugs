#!/bin/bash
# Definitions shared by the portable runner and the maintainer sequence.
portable_phases=(file-sizes hub-lint hub-types web-lint web-types api-types bash-statements hub-tests)

run_portable_phase() {
    local phase=$1 execute=$2 run=$3 work=$4
    local python="$work/venv/bin/python"
    local hub_sources=(hub scripts/check_dependency_advisories.py scripts/dependency_licenses.py scripts/check_published_source.py scripts/check_release_source.py scripts/image-inputs deploy/debian/install.py
        scripts/check_bash_statements.py scripts/sequence_evidence.py deploy/tests/bash_statements.py
        scripts/check_file_sizes.py scripts/release_check.py deploy/tests/release_check.py deploy/tests/release_check_processes.py
        deploy/tests/release_check_runner.py
        deploy/tests/base_image_notices.py deploy/tests/base_image_notice_probe.py)
    shift 4
    case "$phase" in
        python-env) "$execute" "$phase" 45 python3.13 -m venv "$work/venv" ;;
        python-deps) "$execute" "$phase" 180 "$python" -m pip install --no-deps -r hub/requirements-dev.lock ;;
        web-deps)
            "$execute" "$phase" 180 bash -ec '
                npm --prefix web ci --no-audit --no-fund
                exec node scripts/check-playwright-browsers.cjs
            ' ;;
        file-sizes) "$execute" "$phase" 120 "$python" -m scripts.check_file_sizes ;;
        hub-lint)
            "$execute" "$phase" 60 "$python" -m ruff check --config hub/pyproject.toml "${hub_sources[@]}" ;;
        hub-types)
            "$execute" "$phase" 90 "$python" -m mypy --config-file hub/pyproject.toml --explicit-package-bases \
                "${hub_sources[@]}" ;;
        web-lint) "$execute" "$phase" 60 npm --prefix web run lint ;;
        web-types) "$execute" "$phase" 60 npm --prefix web run typecheck ;;
        api-types)
            "$execute" "$phase" 90 bash -eo pipefail -c '
                scripts/generate-api-types "$1" "$2"
                diff -u web/src/api.generated.ts "$2/api.generated.ts"
            ' api-types "$python" "$run" ;;
        bash-statements) "$execute" "$phase" 150 "$python" -m deploy.tests.bash_statements --run "$work/bash-statements" ;;
        hub-tests)
            local verbosity=${1:--q}
            if (( $# > 0 )); then shift; fi
            if (( $# == 0 )); then set -- hub/tests; fi
            "$execute" "$phase" 900 "$python" -m pytest "$verbosity" --durations=3 --basetemp "$work/pytest" "$@" ;;
        *) printf 'Unknown portable phase %s\n' "$phase" >&2; return 2 ;;
    esac
}
