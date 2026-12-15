#!/usr/bin/env bash
# Refuses an OpenAI/LiteLLM-style key ("sk-" and 20 or more of [A-Za-z0-9_-]) or an AWS credential (an access key id,
# a secret access key or session token next to its name, an Amazon Bedrock API key) in the lines a commit adds.
#   tools/check-secret-patterns.sh           the staged changes (the pre-commit hook)
#   tools/check-secret-patterns.sh --tree    every tracked file, as it is now
# Placeholders (sk-..., sk-${...}, sk-test..., an all-capitals variable name; AWS's EXAMPLE keys, XXXX) are accepted; see
# tools/lib/scan_added_lines.awk. Prints the file and line only, never the match.
set -euo pipefail
# awk reads bytes, so text in any encoding (invalid UTF-8 included) scans without errors
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AWK_SCRIPT="$HERE/lib/scan_added_lines.awk"

report() {
    echo "Error: a line above looks like an API key: an OpenAI/LiteLLM key (sk- followed by 20 or more letters, digits," >&2
    echo "_ or -) or an AWS credential (an access key id, a secret access key or session token, a Bedrock API key)." >&2
    echo "Use a placeholder (sk-..., AKIA...EXAMPLE) or keep the key out of git: see the .env and nemesis.toml settings." >&2
}

case "${1:-}" in
    "")
        hits="$(git diff --cached --no-color --no-ext-diff --no-renames -U0 --diff-filter=AM \
            | awk -v mode=pattern -f "$AWK_SCRIPT")" || status=$?
        ;;
    --tree)
        # Every line of every tracked file is an added line against the empty tree
        hits="$(git diff --no-color --no-ext-diff --no-renames -U0 --diff-filter=A \
            "$(git hash-object -t tree /dev/null)" HEAD \
            | awk -v mode=pattern -f "$AWK_SCRIPT")" || status=$?
        ;;
    *)
        echo "usage: $0 [--tree]" >&2
        exit 2
        ;;
esac

if [ "${status:-0}" -gt 1 ]; then
    exit "$status"
fi
if [ -n "$hits" ]; then
    echo "Possible secrets in:" >&2
    sed 's/^/  /' <<< "$hits" >&2
    report
    exit 1
fi
