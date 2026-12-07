#!/usr/bin/env bash
set -e

# Get the absolute path to the project root (one level up from the tools folder)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$(dirname "$SCRIPT_DIR")"

cd "$BASE_DIR"

# Deactivate any active virtual environment so it doesn't interfere
if [ -n "$VIRTUAL_ENV" ]; then
    PATH="$(echo "$PATH" | tr ':' '\n' | grep -Fv "$VIRTUAL_ENV" | paste -sd ':')"
    unset VIRTUAL_ENV
fi

# Pinned so this script, CI and every developer get the same results; bump them here, in prek.toml and in AGENTS.md
# (the ruff floor in pyproject.toml's [tool.ruff] required-version, and the projects' dev groups, should follow)
RUFF_VERSION=0.17.6
TOMBI_VERSION=1.11.4

# Check that ruff is available via uvx
if ! command -v uvx &> /dev/null; then
    echo "Error: 'uvx' not found. Install uv first:"
    echo "  curl -LsSf https://astral.sh/uv/install.sh | sh"
    exit 1
fi

if ! uvx "ruff@$RUFF_VERSION" version &> /dev/null; then
    echo "Error: 'ruff' could not be run via uvx."
    echo "  Try: uvx ruff@$RUFF_VERSION version"
    echo "  Or install ruff directly: uv tool install ruff@$RUFF_VERSION"
    exit 1
fi

# ty's missing-direct-dependency rule reads the dependency graph from uv, which needs uv 0.12.3 or newer
UV_VERSION="$(uv --version | awk '{print $2}')"
if [ "$(printf '%s\n' 0.12.3 "$UV_VERSION" | sort -V | head -n1)" != "0.12.3" ]; then
    echo "Error: uv $UV_VERSION is too old for ty's dependency checks; 0.12.3 or newer is required."
    echo "  Upgrade with: uv self update"
    exit 1
fi

echo "Running ruff check with --fix..."
uvx "ruff@$RUFF_VERSION" check . --fix

echo ""
echo "Running ruff format..."
uvx "ruff@$RUFF_VERSION" format .

# TOML (settings in tombi.toml). nemesis.toml.example is linted but not formatted: tombi would undo the comment
# alignment that keeps it readable (it is generated from EXAMPLE_CONFIG in projects/cli/nemesis_cli/ctl/config.py)
echo ""
echo "Running tombi format and lint..."
uvx "tombi@$TOMBI_VERSION" format
uvx "tombi@$TOMBI_VERSION" lint . nemesis.toml.example

# Projects opt into type checking with a [tool.ty] section in pyproject.toml
TY_PROJECTS=$(grep -l '^\[tool\.ty' "$BASE_DIR"/projects/*/pyproject.toml "$BASE_DIR"/libs/*/pyproject.toml 2>/dev/null | xargs -n1 dirname)

echo ""
echo "Running ty type checking..."
# Check against the lockfiles as they are; don't let uv re-lock (or reformat) them during a lint run
export UV_FROZEN=1
TY_FAILED=0
for PROJECT_DIR in $TY_PROJECTS; do
    PROJECT_NAME="$(basename "$PROJECT_DIR")"
    echo "  Checking $PROJECT_NAME..."
    if ! (cd "$PROJECT_DIR" && uv run ty --version &> /dev/null); then
        echo "  $PROJECT_NAME: ty not installed; add ty to [dependency-groups] dev and run: uv sync"
        TY_FAILED=1
    elif (cd "$PROJECT_DIR" && uv run ty check); then
        echo "  $PROJECT_NAME: passed"
    else
        echo "  $PROJECT_NAME: failed"
        TY_FAILED=1
    fi
done

if [ "$TY_FAILED" -eq 1 ]; then
    echo ""
    echo "ty type checking failed."
    exit 1
fi

echo ""
echo "Linting, formatting, and type checking complete."
