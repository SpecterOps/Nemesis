#!/usr/bin/env bash
# prek pre-push hook: the frontend's type check, as CI's `npm run typecheck` (tsc checks the whole project, `strict`)
set -euo pipefail

FRONTEND="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../projects/frontend" && pwd)"
if [ ! -x "$FRONTEND/node_modules/.bin/tsc" ]; then
    echo "TypeScript is not installed in projects/frontend. Run: (cd projects/frontend && npm ci)" >&2
    exit 1
fi
cd "$FRONTEND"
exec node_modules/.bin/tsc --noEmit -p .
