#!/usr/bin/env bash
# prek pre-push hook: ty for each Python project (projects/*, libs/*) a pushed file is in, as tools/lint.sh does for all
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Check against the lockfiles as they are; don't let uv re-lock them
export UV_FROZEN=1
# uv run would use an active virtualenv's path instead of the project's own
unset VIRTUAL_ENV

projects=()
for file in "$@"; do
    case "$file" in
        projects/*/* | libs/*/*) ;;
        *) continue ;;
    esac
    project="$(cut -d/ -f1-2 <<< "$file")"
    # Only projects that configure ty, once each
    if grep -q '^\[tool\.ty' "$ROOT/$project/pyproject.toml" 2> /dev/null \
        && [[ " ${projects[*]} " != *" $project "* ]]; then
        projects+=("$project")
    fi
done

failed=0
for project in "${projects[@]}"; do
    echo "ty: $project"
    (cd "$ROOT/$project" && uv run ty check) || failed=1
done
exit "$failed"
