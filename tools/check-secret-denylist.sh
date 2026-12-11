#!/usr/bin/env bash
# Refuses the strings of a local denylist (a hostname, a key: whatever must never reach this repository's history) in
# the lines a commit adds. The list is a file inside .git, so it can never be committed:
#   $(git rev-parse --git-path info/secret-denylist)
# one fixed string per line; blank lines and lines starting with # are ignored. Without the file every check passes.
#
#   tools/check-secret-denylist.sh                    the staged changes (the pre-commit hook)
#   tools/check-secret-denylist.sh --pre-push         the commits being pushed (the pre-push hook)
#   tools/check-secret-denylist.sh --range A..B       the commits in a range
#   tools/check-secret-denylist.sh --history          every commit of every ref, to run on demand
#
# Prints the file and line (or, for commits, the commit id and the file and line), never the string.
# --pre-push takes the range prek gives it (PRE_COMMIT_FROM_REF / PRE_COMMIT_TO_REF); a new branch has no remote
# commit to start from, so every commit of it that is on no remote ref is checked.
set -euo pipefail
# awk reads bytes, so text in any encoding (invalid UTF-8 included) scans without errors
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AWK_SCRIPT="$HERE/lib/scan_added_lines.awk"
ZEROS='^0+$'

DENYLIST="$(git rev-parse --path-format=absolute --git-path info/secret-denylist)"
if [ ! -f "$DENYLIST" ]; then
    exit 0
fi

# The unified diff of each commit in the revision arguments, with a "commit <id>" line before it
log_diff() {
    git log --no-color --no-ext-diff --no-renames --format='commit %H' -p -U0 "$@"
}

status=0
case "${1:-}" in
    "")
        hits="$(git diff --cached --no-color --no-ext-diff --no-renames -U0 --diff-filter=AM \
            | awk -v mode=denylist -v list="$DENYLIST" -f "$AWK_SCRIPT" "$DENYLIST" -)" || status=$?
        ;;
    --history)
        hits="$(log_diff --all | awk -v mode=denylist -v list="$DENYLIST" -f "$AWK_SCRIPT" "$DENYLIST" -)" || status=$?
        ;;
    --range)
        [ -n "${2:-}" ] || { echo "usage: $0 --range A..B" >&2; exit 2; }
        hits="$(log_diff "$2" | awk -v mode=denylist -v list="$DENYLIST" -f "$AWK_SCRIPT" "$DENYLIST" -)" || status=$?
        ;;
    --pre-push)
        from="${PRE_COMMIT_FROM_REF:-${PREK_FROM_REF:-}}"
        to="${PRE_COMMIT_TO_REF:-${PREK_TO_REF:-HEAD}}"
        if [[ "$to" =~ $ZEROS ]]; then
            exit 0 # deleting a branch pushes no commits
        fi
        if [ -n "$from" ] && ! [[ "$from" =~ $ZEROS ]]; then
            revs=("$from..$to")
        else
            revs=("$to" --not --remotes)
        fi
        hits="$(log_diff "${revs[@]}" | awk -v mode=denylist -v list="$DENYLIST" -f "$AWK_SCRIPT" "$DENYLIST" -)" || status=$?
        ;;
    *)
        echo "usage: $0 [--pre-push | --range A..B | --history]" >&2
        exit 2
        ;;
esac

if [ "$status" -gt 1 ]; then
    exit "$status"
fi
if [ -n "$hits" ]; then
    echo "A string of the local denylist ($(basename "$(dirname "$DENYLIST")")/$(basename "$DENYLIST") in .git) is in:" >&2
    sed 's/^/  /' <<< "$hits" >&2
    echo "Remove it from the change (or, for a commit, from the history) before it is committed or pushed." >&2
    exit 1
fi
