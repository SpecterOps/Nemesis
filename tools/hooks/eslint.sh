#!/usr/bin/env bash
# prek hook: ESLint (the frontend's own, with its eslint.config.js) on the frontend files given, as CI's `npm run lint`
set -euo pipefail

FRONTEND="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../projects/frontend" && pwd)"
if [ ! -x "$FRONTEND/node_modules/.bin/eslint" ]; then
    echo "ESLint is not installed in projects/frontend. Run: (cd projects/frontend && npm ci)" >&2
    exit 1
fi

# prek passes paths from the repo root; ESLint runs in projects/frontend
files=()
for file in "$@"; do
    files+=("${file#projects/frontend/}")
done
cd "$FRONTEND"
# Warnings fail the hook as they fail CI (npm run lint)
exec node_modules/.bin/eslint --max-warnings=0 --no-warn-ignored "${files[@]}"
