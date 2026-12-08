"""tools/version.py: run with `uvx pytest tools/tests` from the repo root."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import version as v  # noqa: E402

CHANGELOG = """# Changelog

## [Unreleased]

{unreleased}

## [1.2.3] - 2026-01-02

### Fixed

- Something
"""

PYPROJECT = """[project]
name = "web_api"
version = "{version}"
dependencies = ["common"]

[tool.uv.sources]
common = {{ path = "../../libs/common", editable = true }}
"""

UV_LOCK = """version = 1

[[package]]
name = "common"
version = "{version}"
source = {{ editable = "../../libs/common" }}

[[package]]
name = "httpx"
version = "0.28.1"
source = {{ registry = "https://pypi.org/simple" }}

[[package]]
name = "web-api"
version = "{version}"
source = {{ editable = "." }}
"""

CHART = """apiVersion: v2
name: nemesis
version: {version}
appVersion: "{version}"
dependencies:
  - name: dapr
    version: 1.16.0
"""


@pytest.fixture
def repo(tmp_path):
    """A small checkout at 1.2.3 with one of each versioned file."""
    (tmp_path / "VERSION").write_text("1.2.3\n")
    (tmp_path / "CHANGELOG.md").write_text(CHANGELOG.format(unreleased="### Added\n\n- A feature"))
    for path in ("projects/web_api", "libs/common", "projects/cli", "projects/frontend", "k8s/helm/nemesis"):
        (tmp_path / path).mkdir(parents=True)
    (tmp_path / "projects/web_api/pyproject.toml").write_text(PYPROJECT.format(version="1.2.3"))
    (tmp_path / "projects/web_api/uv.lock").write_text(UV_LOCK.format(version="1.2.3"))
    (tmp_path / "libs/common/pyproject.toml").write_text('[project]\nname = "common"\nversion = "1.2.3"\n')
    (tmp_path / "projects/cli/pyproject.toml").write_text('[project]\nname = "cli"\ndynamic = ["version"]\n')
    (tmp_path / "projects/frontend/package.json").write_text(
        json.dumps({"name": "frontend", "version": "1.2.3", "dependencies": {"react": "^18.0.0"}}, indent=2) + "\n"
    )
    lock = {"name": "frontend", "version": "1.2.3", "packages": {"": {"name": "frontend", "version": "1.2.3"}}}
    (tmp_path / "projects/frontend/package-lock.json").write_text(json.dumps(lock, indent=2) + "\n")
    (tmp_path / "k8s/helm/nemesis/Chart.yaml").write_text(CHART.format(version="1.2.3"))
    return tmp_path


@pytest.mark.parametrize(("bump", "expected"), [("major", "2.0.0"), ("minor", "1.3.0"), ("patch", "1.2.4")])
def test_bumped(bump, expected):
    assert v.bumped("1.2.3", bump) == expected


@pytest.mark.parametrize("version", ["1.2", "v1.2.3", "1.2.3-rc.1", "01.2.3", ""])
def test_parse_rejects_non_release_versions(version):
    with pytest.raises(v.VersionError):
        v.parse(version)


@pytest.mark.parametrize(
    ("unreleased", "bump"),
    [
        ("### Fixed\n\n- A bug", "patch"),
        ("### Security\n\n- A fix\n\n### Fixed\n\n- A bug", "patch"),
        ("### Added\n\n- A feature\n\n### Fixed\n\n- A bug", "minor"),
        ("### Changed\n\n- A change", "minor"),
        ("### Deprecated\n\n- An old flag", "minor"),
        ("### Development\n\n- A lint rule", "patch"),
        ("### Development\n\n- A lint rule\n\n### Added\n\n- A feature", "minor"),
        ("### Removed\n\n- A feature", "major"),
        ("### Changed\n\n- BREAKING: settings renamed", "major"),
        # A heading with nothing under it doesn't count
        ("### Removed\n\n### Fixed\n\n- A bug", "patch"),
    ],
)
def test_unreleased_bump(unreleased, bump):
    assert v.unreleased_bump(CHANGELOG.format(unreleased=unreleased)) == bump


@pytest.mark.parametrize("changelog", [CHANGELOG.format(unreleased=""), "# Changelog\n\n## [1.0.0]\n\n- x\n"])
def test_unreleased_bump_needs_changes(changelog):
    with pytest.raises(v.VersionError):
        v.unreleased_bump(changelog)


def test_release_changelog_dates_the_unreleased_changes():
    changelog = CHANGELOG.format(unreleased="### Added\n\n- A feature")
    released = v.release_changelog(changelog, "1.3.0", "2026-12-07")
    assert "## [Unreleased]\n\n## [1.3.0] - 2026-12-07\n\n### Added\n\n- A feature" in released
    assert v.section(released, "Unreleased").strip() == ""
    assert v.section(released, "1.3.0").strip() == "### Added\n\n- A feature"


def test_release_changelog_refuses_a_released_version():
    with pytest.raises(v.VersionError, match=r"already has a \[1.2.3\]"):
        v.release_changelog(CHANGELOG.format(unreleased="- x"), "1.2.3", "2026-12-07")


def test_check_passes_when_everything_agrees(repo):
    assert v.check(repo) == []


def test_check_names_each_disagreement(repo):
    (repo / "libs/common/pyproject.toml").write_text('[project]\nname = "common"\nversion = "0.1.0"\n')
    chart = repo / "k8s/helm/nemesis/Chart.yaml"
    chart.write_text(chart.read_text().replace('appVersion: "1.2.3"', 'appVersion: "2.0.0"'))
    (repo / "VERSION").write_text("1.2.4\n")
    problems = v.check(repo)
    assert "libs/common/pyproject.toml has 0.1.0" in problems
    assert "k8s/helm/nemesis/Chart.yaml has 1.2.3, 2.0.0" in problems
    assert "CHANGELOG.md has no [1.2.4] section" in problems


def test_write_version_touches_only_our_versions(repo):
    changed = v.write_version("2.0.0", repo)
    assert "projects/cli/pyproject.toml" not in changed
    assert v.check(repo) == ["CHANGELOG.md has no [2.0.0] section"]
    lock = (repo / "projects/web_api/uv.lock").read_text()
    assert 'name = "httpx"\nversion = "0.28.1"' in lock
    assert "version = 1\n" in lock
    chart = (repo / "k8s/helm/nemesis/Chart.yaml").read_text()
    assert "    version: 1.16.0" in chart
    assert json.loads((repo / "projects/frontend/package.json").read_text())["dependencies"] == {"react": "^18.0.0"}
    assert v.write_version("2.0.0", repo) == []


def test_write_version_rejects_a_bad_version(repo):
    with pytest.raises(v.VersionError):
        v.write_version("2.0", repo)
    assert v.check(repo) == []


def test_release_command(repo, capsys):
    assert v.main(["release", "--date", "2026-12-07"], root=repo) == 0
    assert capsys.readouterr().out == "1.3.0\n"
    assert v.read_version(repo) == "1.3.0"
    assert v.check(repo) == []
    assert v.main(["notes"], root=repo) == 0
    assert capsys.readouterr().out == "### Added\n\n- A feature\n"


def test_release_command_with_a_forced_bump(repo, capsys):
    assert v.main(["release", "--bump", "major"], root=repo) == 0
    assert capsys.readouterr().out == "2.0.0\n"


def test_release_command_with_nothing_to_release(repo, capsys):
    (repo / "CHANGELOG.md").write_text(CHANGELOG.format(unreleased=""))
    assert v.main(["release"], root=repo) == 1
    assert "lists no changes" in capsys.readouterr().err
    assert v.read_version(repo) == "1.2.3"


def test_next_command_changes_nothing(repo, capsys):
    before = {p: p.read_text() for p in repo.rglob("*") if p.is_file()}
    assert v.main(["next"], root=repo) == 0
    assert capsys.readouterr().out == "1.3.0\n"
    assert before == {p: p.read_text() for p in repo.rglob("*") if p.is_file()}


def test_check_command_fails_on_a_mismatch(repo, capsys):
    (repo / "projects/frontend/package.json").write_text('{"version": "0.1.0"}\n')
    assert v.main(["check"], root=repo) == 1
    assert "projects/frontend/package.json has 0.1.0" in capsys.readouterr().err


def test_notes_for_an_unknown_version(repo, capsys):
    assert v.main(["notes", "9.9.9"], root=repo) == 1
    assert "no [9.9.9] section" in capsys.readouterr().err
