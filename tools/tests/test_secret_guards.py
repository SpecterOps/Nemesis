"""tools/check-secret-patterns.sh and tools/check-secret-denylist.sh: run with `uvx pytest tools/tests` from the repo
root. Every test works in a temporary git repository (never this one) with fake keys built at run time."""

import os
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent
PATTERNS = TOOLS / "check-secret-patterns.sh"
DENYLIST = TOOLS / "check-secret-denylist.sh"

FAKE_KEY = "sk-" + "aB3dE5gH7jK9mN1pQ3sT5v"  # 22 characters after the prefix, as a real key has
FAKE_HOST = "secret-host-" + "7f3k2.example.net"
ZEROS = "0" * 40
CLEAN_ENV = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """The environment without git's own variables: run from a git hook (GIT_DIR, GIT_INDEX_FILE), the tests' git
    commands would otherwise act on the checkout being committed instead of their temporary repository."""
    inherited = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    return {**inherited, **CLEAN_ENV, **(extra or {})}


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
        env=clean_env(),
    )
    return result.stdout.strip()


def commit(repo: Path, name: str, content: str, message: str = "c") -> str:
    (repo / name).write_text(content)
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def run(script: Path, repo: Path, *args: str, env: dict[str, str] | None = None):
    return subprocess.run(
        ["bash", str(script), *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
        env=clean_env(env),
    )


def output(result) -> str:
    return result.stdout + result.stderr


def push_range(from_ref: str, to_ref: str) -> dict[str, str]:
    """What prek sets for a pre-push hook."""
    return {"PRE_COMMIT_FROM_REF": from_ref, "PRE_COMMIT_TO_REF": to_ref}


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    commit(path, "README", "hello\n", "first")
    return path


def set_denylist(repo: Path, *lines: str) -> Path:
    path = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-path", "info/secret-denylist"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")
    return path


def stage(repo: Path, name: str, content: str) -> None:
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    git(repo, "add", name)


# --- the key pattern ---


def test_a_staged_key_is_refused_by_file_and_line_without_printing_it(repo):
    stage(repo, "app.py", f'x = 1\nKEY = "{FAKE_KEY}"\n')
    result = run(PATTERNS, repo)
    assert result.returncode == 1
    assert "app.py:2" in output(result)
    assert FAKE_KEY not in output(result)
    assert FAKE_KEY[3:] not in output(result)


@pytest.mark.parametrize(
    "line",
    [
        "key: sk-...",
        "Authorization: Bearer sk-<your key>",
        "LITELLM_MASTER_KEY: sk-${LITELLM_ADMIN_PASSWORD}",
        "x-litellm-api-key: Bearer sk-$${LITELLM_ADMIN_PASSWORD}",
        "SECRET = " + '"sk-' + 'test-key-for-unit-testing-only"',
        "SECRET = " + '"sk-' + 'live-0123456789abcdefghijkl"',
        "credential: 'admin:sk-" + "LITELLM_ADMIN_PASSWORD'",
        "a short one: sk-abc123",
        "inside a word: disk-" + "aB3dE5gH7jK9mN1pQ3sT5v",
        "ellipsis sk-test…",
    ],
)
def test_placeholders_pass(repo, line):
    stage(repo, "doc.md", line + "\n")
    result = run(PATTERNS, repo)
    assert result.returncode == 0, output(result)


# --- AWS credentials (built at run time, so this file holds none) ---

B64 = "aZ3bY7cX1dW5eV9fU2gT6hS0iR4jQ8kP"  # mixed case and digits, as base64 is
AWS_ID = "AK" + "IA" + "Q7RZ3MB2VX4KD9TN"  # an access key id: AKIA and 16 capitals or digits
AWS_SECRET = (B64 + B64)[:40]
AWS_SESSION = (B64 * 5)[:120]
BEDROCK_LONG = "AB" + "SK" + "QmVkcm9ja0FQSUtleS" + (B64 * 3)[:70]
BEDROCK_SHORT = "bedrock-" + "api-key-" + (B64 * 3)[:80]


@pytest.mark.parametrize(
    "line",
    [
        f"aws_access_key_id = {AWS_ID}",
        f'"AccessKeyId": "{"AS" + AWS_ID[2:]}"',
        f"aws_secret_access_key = {AWS_SECRET}",
        f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}",
        f'  SecretAccessKey: "{AWS_SECRET}"',
        f"export AWS_SESSION_TOKEN={AWS_SESSION}",
        f"AWS_BEARER_TOKEN_BEDROCK={BEDROCK_LONG}",
        f"Authorization: Bearer {BEDROCK_SHORT}",
    ],
)
def test_an_aws_credential_is_refused_without_printing_it(repo, line):
    stage(repo, "creds.txt", "x\n" + line + "\n")
    result = run(PATTERNS, repo)
    assert result.returncode == 1, line
    assert "creds.txt:2" in output(result)
    for value in (AWS_ID, AWS_SECRET, AWS_SESSION, BEDROCK_LONG, BEDROCK_SHORT):
        assert value not in output(result)


@pytest.mark.parametrize(
    "line",
    [
        "aws_access_key_id = AK" + "IAIOSFODNN7EXAMPLE",  # AWS's documentation examples
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
        "aws_access_key_id = AK" + "IAXXXXXXXXXXXXXXXX",
        "fixture = AK" + "IAQ7RZ3MDEADBEEF0001",
        "too short: AK" + "IAQ7RZ3MB2VX4KD9",
        "too long: AK" + "IAQ7RZ3MB2VX4KD9TNQQ",
        "inside a word: XAK" + "IAQ7RZ3MB2VX4KD9TN",
        f"a hash with no AWS name next to it: {AWS_SECRET}",
        "AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}",
        'aws_secret_access_key = "<your secret access key>"',
        "AWS_SESSION_TOKEN=",
        "AWS_BEARER_TOKEN_BEDROCK=AB" + "SK...",
        "token: bedrock-" + "api-key-<the short-term key>",
    ],
)
def test_aws_placeholders_and_lookalikes_pass(repo, line):
    stage(repo, "doc.md", line + "\n")
    result = run(PATTERNS, repo)
    assert result.returncode == 0, line + "\n" + output(result)


def test_tree_mode_finds_an_aws_key(repo):
    commit(repo, "aws.ini", f"[default]\naws_access_key_id = {AWS_ID}\n")
    result = run(PATTERNS, repo, "--tree")
    assert result.returncode == 1
    assert "aws.ini:2" in output(result)
    assert AWS_ID not in output(result)


def test_only_added_lines_count(repo):
    commit(repo, "old.txt", f"{FAKE_KEY}\n", "an old key")
    stage(repo, "old.txt", f"{FAKE_KEY}\nnew line\n")  # the key is context, not added
    assert run(PATTERNS, repo).returncode == 0
    stage(repo, "old.txt", "new line\n")  # taking it out adds nothing either
    assert run(PATTERNS, repo).returncode == 0


def test_an_unstaged_key_is_not_checked(repo):
    (repo / "wip.txt").write_text(FAKE_KEY + "\n")
    assert run(PATTERNS, repo).returncode == 0


def test_tree_mode_checks_every_tracked_file(repo):
    assert run(PATTERNS, repo, "--tree").returncode == 0
    commit(repo, "conf.yml", f"a: 1\nb: {FAKE_KEY}\n")
    result = run(PATTERNS, repo, "--tree")
    assert result.returncode == 1
    assert "conf.yml:2" in output(result)
    assert FAKE_KEY not in output(result)


def test_an_unknown_argument_is_a_usage_error(repo):
    assert run(PATTERNS, repo, "--nope").returncode == 2


# --- the local denylist ---


def test_without_a_denylist_everything_passes(repo):
    stage(repo, "a.txt", FAKE_HOST + "\n")
    assert run(DENYLIST, repo).returncode == 0
    assert run(DENYLIST, repo, "--history").returncode == 0
    assert run(DENYLIST, repo, "--pre-push").returncode == 0


def test_a_staged_match_fails_without_printing_the_string(repo):
    set_denylist(repo, "# the lab's gateway", "", FAKE_HOST)
    stage(repo, "deploy/notes.txt", "one\ntwo\nuse " + FAKE_HOST + "/v1 here\n")
    result = run(DENYLIST, repo)
    assert result.returncode == 1
    assert "deploy/notes.txt:3" in output(result)
    assert FAKE_HOST not in output(result)
    assert "7f3k2" not in output(result)


def test_comments_and_blank_lines_in_the_denylist_match_nothing(repo):
    set_denylist(repo, "# " + FAKE_HOST, "")
    stage(repo, "a.txt", FAKE_HOST + "\nplain text\n")
    # the comment is not an entry, and neither is the blank line (which would match everything)
    assert run(DENYLIST, repo).returncode == 0


def test_a_staged_file_without_a_match_passes(repo):
    set_denylist(repo, FAKE_HOST)
    stage(repo, "a.txt", "nothing to see\n")
    assert run(DENYLIST, repo).returncode == 0


def test_the_denylist_lives_inside_git_and_cannot_be_committed(repo):
    path = set_denylist(repo, FAKE_HOST)
    assert ".git" in path.parts
    assert "secret-denylist" not in git(repo, "status", "--porcelain", "--ignored")


# --- the pre-push range ---


@pytest.fixture
def pushed(repo):
    """origin/main has an old commit holding the host; then come a clean commit and one with the host."""
    old = commit(repo, "old.txt", f"{FAKE_HOST}\n", "already pushed")
    git(repo, "update-ref", "refs/remotes/origin/main", old)
    clean = commit(repo, "clean.txt", "fine\n", "clean")
    bad = commit(repo, "bad.txt", f"x\n{FAKE_HOST}\n", "bad")
    set_denylist(repo, FAKE_HOST)
    return {"old": old, "clean": clean, "bad": bad}


def test_pre_push_checks_the_commits_in_the_given_range_only(repo, pushed):
    # old is on the remote and holds the host, but it is not pushed again
    ok = run(DENYLIST, repo, "--pre-push", env=push_range(pushed["old"], pushed["clean"]))
    assert ok.returncode == 0, output(ok)
    result = run(DENYLIST, repo, "--pre-push", env=push_range(pushed["clean"], pushed["bad"]))
    assert result.returncode == 1
    assert pushed["bad"] in output(result) and "bad.txt:2" in output(result)
    assert pushed["old"] not in output(result)
    assert FAKE_HOST not in output(result)
    # the whole push, from the remote's tip: the bad commit is in it
    assert run(DENYLIST, repo, "--pre-push", env=push_range(pushed["old"], pushed["bad"])).returncode == 1


def test_pre_push_of_a_new_branch_checks_every_commit_not_on_a_remote(repo, pushed):
    result = run(DENYLIST, repo, "--pre-push", env=push_range(ZEROS, pushed["bad"]))
    assert result.returncode == 1
    assert pushed["bad"] in output(result)
    assert pushed["old"] not in output(result)  # it is on origin/main
    # without any ref from prek: what HEAD has that no remote has
    assert run(DENYLIST, repo, "--pre-push").returncode == 1


def test_pre_push_of_a_clean_new_branch_passes(repo, pushed):
    git(repo, "update-ref", "refs/remotes/origin/main", pushed["bad"])
    assert run(DENYLIST, repo, "--pre-push").returncode == 0


def test_deleting_a_branch_pushes_no_commits(repo, pushed):
    assert run(DENYLIST, repo, "--pre-push", env=push_range(pushed["bad"], ZEROS)).returncode == 0


def test_range_checks_the_commits_between_two_refs(repo, pushed):
    assert run(DENYLIST, repo, "--range", f"{pushed['old']}..{pushed['clean']}").returncode == 0
    result = run(DENYLIST, repo, "--range", f"{pushed['old']}..{pushed['bad']}")
    assert result.returncode == 1 and pushed["bad"] in output(result)


# --- history ---


def test_history_finds_an_old_commit_on_any_ref_and_names_only_commits(repo):
    git(repo, "checkout", "-q", "-b", "side")
    leaked = commit(repo, "leak.txt", f"a\nb\n{FAKE_HOST}\n", "leaks")
    commit(repo, "leak.txt", "gone\n", "removes it")  # the working tree is clean, the history is not
    git(repo, "checkout", "-q", "main")
    set_denylist(repo, FAKE_HOST)
    result = run(DENYLIST, repo, "--history")
    assert result.returncode == 1
    assert leaked in output(result) and "leak.txt:3" in output(result)
    assert FAKE_HOST not in output(result)


def test_history_without_a_match_passes(repo):
    set_denylist(repo, FAKE_HOST)
    assert run(DENYLIST, repo, "--history").returncode == 0


def test_an_unknown_argument_is_a_usage_error_for_the_denylist_too(repo):
    set_denylist(repo, FAKE_HOST)
    assert run(DENYLIST, repo, "--nope").returncode == 2
    assert run(DENYLIST, repo, "--range").returncode == 2
