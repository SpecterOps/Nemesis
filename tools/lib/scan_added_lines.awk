# Scans the lines a unified diff adds (git diff / git log -p, with -U0) for secrets, and reports where, never what.
# Used by tools/check-secret-patterns.sh and tools/check-secret-denylist.sh; works with awk, gawk and mawk.
#
#   awk -v mode=pattern -f scan_added_lines.awk            < diff
#   awk -v mode=denylist -v list=FILE -f scan_added_lines.awk FILE -     < diff
#
# mode=pattern:  an OpenAI/LiteLLM-style key: "sk-" (not inside a longer word) and 20 or more of [A-Za-z0-9_-], other
#                than the placeholders and fixtures in is_placeholder(); or an AWS credential (has_aws_key()): an access
#                key id (AKIA, ASIA, ABIA or ACCA and 16 capitals or digits), a secret access key or session token on a
#                line that names it, or an Amazon Bedrock API key (ABSK... long-term, bedrock-api-key-... short-term).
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

# The length of the run of characters matching CLS (a bracket expression) in TEXT from position POS
function run_length(text, pos, cls,    n) {
    n = 0
    while (substr(text, pos + n, 1) ~ cls) n++
    return n
}

# Documentation and test values: AWS's own examples (AKIAIOSFODNN7EXAMPLE, ...EXAMPLEKEY), DEADBEEF, XXXX, zero fill
function is_aws_placeholder(token) {
    return token ~ /EXAMPLE|example|DEADBEEF|deadbeef|XXXX|xxxx|00000000/
}

# PREFIX (not inside a longer word) followed by at least MIN characters of CLS, other than a placeholder; EXACT: the
# run must be exactly MIN long (an access key id is 16 characters after its prefix)
function has_prefixed(text, prefix, cls, min, exact,    offset, start, pos, n, token) {
    offset = 1
    while ((start = index(substr(text, offset), prefix)) > 0) {
        pos = offset + start - 1
        offset = pos + length(prefix)
        if (pos > 1 && substr(text, pos - 1, 1) ~ /[A-Za-z0-9_\/+-]/) continue
        n = run_length(text, pos + length(prefix), cls)
        if (n < min || (exact && n != min)) continue
        token = substr(text, pos, length(prefix) + n)
        if (!is_aws_placeholder(token)) return 1
    }
    return 0
}

# A run of at least MIN characters of base64 ([A-Za-z0-9/+=]) after position FROM, other than a placeholder
function has_base64_run(text, from, min,    pos, n, token) {
    pos = from
    while (pos <= length(text)) {
        n = run_length(text, pos, "[A-Za-z0-9/+=]")
        if (n >= min) {
            token = substr(text, pos, n)
            if (!is_aws_placeholder(token) && token ~ /[a-z]/ && token ~ /[0-9]/) return 1
        }
        pos += (n > 0 ? n : 1)
    }
    return 0
}

function has_aws_key(text,    lower, at) {
    if (has_prefixed(text, "AKIA", "[A-Z0-9]", 16, 1)) return 1
    if (has_prefixed(text, "ASIA", "[A-Z0-9]", 16, 1)) return 1
    if (has_prefixed(text, "ABIA", "[A-Z0-9]", 16, 1)) return 1
    if (has_prefixed(text, "ACCA", "[A-Z0-9]", 16, 1)) return 1
    if (has_prefixed(text, "ABSK", "[A-Za-z0-9/+=]", 40, 0)) return 1
    if (has_prefixed(text, "bedrock-api-key-", "[A-Za-z0-9/+=_-]", 40, 0)) return 1
    # A secret access key (40 characters of base64) or a session token (100 or more) is only told apart from other
    # base64 by the name next to it
    lower = tolower(text)
    gsub(/-/, "_", lower)
    if ((at = index(lower, "secret_access_key")) > 0 || (at = index(lower, "secretaccesskey")) > 0 \
        || (at = index(lower, "aws_secret_key")) > 0) {
        if (has_base64_run(text, at, 40)) return 1
    }
    if ((at = index(lower, "session_token")) > 0 || (at = index(lower, "sessiontoken")) > 0) {
        if (lower ~ /aws|amz|sts/ && has_base64_run(text, at, 100)) return 1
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
        if (has_key(text) || has_aws_key(text)) report()
    } else {
        for (i = 1; i <= count; i++) {
            if (index(text, entries[i]) > 0) { report(); break }
        }
    }
    line++
    next
}
END { exit found ? 1 : 0 }
