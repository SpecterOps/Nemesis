# Scans the lines a unified diff adds (git diff / git log -p, with -U0) for secrets, and reports where, never what.
# Used by tools/check-secret-patterns.sh and tools/check-secret-denylist.sh; works with awk, gawk and mawk.
#
#   awk -v mode=pattern -f scan_added_lines.awk            < diff
#   awk -v mode=denylist -v list=FILE -f scan_added_lines.awk FILE -     < diff
#
# mode=pattern:  an OpenAI/LiteLLM-style key: "sk-" (not inside a longer word) and 20 or more of [A-Za-z0-9_-], other
#                than the placeholders and fixtures in is_placeholder().
# mode=denylist: any line of FILE (a fixed string per line; blank lines and lines starting with # are ignored).
#
# Each hit is printed as "<commit> <file>:<line>" ("<file>:<line>" without commits), and the exit status is 1 when
# there is one. "commit <id>" lines (git log --format="commit %H") mark each commit's section.

function is_word_char(c) {
    return c ~ /[A-Za-z0-9_-]/
}

# What the pattern mode accepts as not a real key: documentation and test fixtures, and an all-capitals variable name
# (sk-LITELLM_ADMIN_PASSWORD)
function is_placeholder(token,    rest) {
    rest = substr(token, 4)
    if (rest ~ /^(test|live-0123|example|fake|dummy|placeholder)/) return 1
    if (rest ~ /^[A-Z0-9_]+$/) return 1
    return 0
}

function has_key(text,    start, pos, n, c, token, offset) {
    offset = 1
    while ((start = index(substr(text, offset), "sk-")) > 0) {
        pos = offset + start - 1
        offset = pos + 3
        if (pos > 1 && is_word_char(substr(text, pos - 1, 1))) continue
        n = 0
        while (is_word_char(substr(text, pos + 3 + n, 1))) n++
        if (n < 20) continue
        token = substr(text, pos, 3 + n)
        if (!is_placeholder(token)) return 1
    }
    return 0
}

function report() {
    printf "%s%s:%d\n", (commit == "" ? "" : commit " "), file, line
    found = 1
}

BEGIN {
    FS = "\n"
    if (mode != "pattern" && mode != "denylist") {
        print "scan_added_lines.awk: mode must be pattern or denylist" > "/dev/stderr"
        exit 2
    }
}

# The denylist's own file comes first
mode == "denylist" && FILENAME == list {
    sub(/\r$/, "")
    if ($0 != "" && substr($0, 1, 1) != "#") entries[++count] = $0
    next
}

/^commit [0-9a-f]+$/ { commit = substr($0, 8); header = 0; in_hunk = 0; next }
/^diff --git / { header = 1; in_hunk = 0; next }
header && /^\+\+\+ / {
    file = substr($0, 7)
    if ($0 == "+++ /dev/null") file = ""
    next
}
header && /^(---|index|new file|deleted file|old mode|new mode|similarity|rename|copy|Binary)/ { next }
/^@@ / {
    header = 0
    in_hunk = 1
    split($0, parts, " ")
    spec = parts[3]               # +start[,count]
    sub(/^\+/, "", spec)
    sub(/,.*/, "", spec)
    line = spec + 0
    next
}
in_hunk && /^\+/ {
    text = substr($0, 2)
    if (mode == "pattern") {
        if (has_key(text)) report()
    } else {
        for (i = 1; i <= count; i++) {
            if (index(text, entries[i]) > 0) { report(); break }
        }
    }
    line++
    next
}
END { exit found ? 1 : 0 }
