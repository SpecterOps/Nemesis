#!/usr/bin/env bash
# prek pre-push hook: the frontend's typed ESLint run, as CI's `npm run lint:types` (unhandled promises and
# stringified objects need type information, which is too slow for the pre-commit ESLint hook)
set -euo pipefail

FRONTEND="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../projects/frontend" && pwd)"
if [ ! -x "$FRONTEND/node_modules/.bin/eslint" ]; then
    echo "ESLint is not installed in projects/frontend. Run: (cd projects/frontend && npm ci)" >&2
    exit 1
fi
cd "$FRONTEND"
exec npm run --silent lint:types
