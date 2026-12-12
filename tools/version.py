#!/usr/bin/env python3
"""Nemesis's version: one SemVer (MAJOR.MINOR.PATCH) in the repo-root VERSION file, written into every manifest.

    tools/version.py show               print the version
    tools/version.py check              fail if a manifest or CHANGELOG.md disagrees with VERSION (a prek hook)
    tools/version.py next               print the version the next release gets, from CHANGELOG.md's Unreleased
    tools/version.py release [--bump B] release: bump VERSION, write it everywhere, date the Unreleased changes
    tools/version.py set X.Y.Z          write a version everywhere without touching CHANGELOG.md
    tools/version.py notes [X.Y.Z]      print a release's CHANGELOG.md section (the GitHub release notes)

The bump follows the Unreleased section's headings (Keep a Changelog): a Removed section or a line marked BREAKING is
a major release, Added, Changed or Deprecated a minor one, and only Fixed, Security or Development a patch. --bump
overrides it.

Written: the static [project] version of every pyproject.toml under projects/ and libs/, the local packages' versions
in their uv.lock files, the frontend's package.json and package-lock.json, and the Helm chart's version and
appVersion. The CLI (projects/cli) takes its version from the release tag (hatch-vcs), so it is left alone.
Standard library only: it runs without a virtualenv, in CI and in the prek hook.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
BUMPS = ("major", "minor", "patch")

# [project]'s version line; a project with dynamic = ["version"] has none
PYPROJECT_VERSION = re.compile(r'(?m)^(\[project\][^\[]*?^version = ")([^"]*)(")', re.DOTALL)
# A local package (the project itself or a path dependency) in a uv.lock: its version is the one we set
UV_LOCK_LOCAL = re.compile(
    r'(?m)^(name = "[^"]+"\nversion = ")([^"]*)("\nsource = \{ (?:editable|directory|virtual) = )'
)
CHART_FIELD = re.compile(r'(?m)^(version: |appVersion: ")([^"\n]*)("?)$')

UNRELEASED = "## [Unreleased]"
SECTION = re.compile(r"(?m)^## \[([^\]]+)\]")


class VersionError(Exception):
    pass


def parse(version: str) -> tuple[int, int, int]:
    match = SEMVER.match(version)
    if not match:
        raise VersionError(f"{version!r} is not a MAJOR.MINOR.PATCH version")
    return int(match[1]), int(match[2]), int(match[3])


def bumped(version: str, bump: str) -> str:
    major, minor, patch = parse(version)
    if bump == "major":
        return f"{major + 1}.0.0"
    if bump == "minor":
        return f"{major}.{minor + 1}.0"
    if bump == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise VersionError(f"unknown bump {bump!r} (one of {', '.join(BUMPS)})")


def read_version(root: Path = ROOT) -> str:
    version = (root / "VERSION").read_text().strip()
    parse(version)
    return version


# --- CHANGELOG.md ------------------------------------------------------------------------------------------------


def section(changelog: str, name: str) -> str | None:
    """The body of the `## [name]` section, without its heading; None when there is no such section."""
    headings = list(SECTION.finditer(changelog))
    for i, heading in enumerate(headings):
        if heading[1] == name:
            end = headings[i + 1].start() if i + 1 < len(headings) else len(changelog)
            # Past the rest of the heading line (a release's " - date")
            _, _, body = changelog[heading.end() : end].partition("\n")
            return body
    return None


def unreleased_bump(changelog: str) -> str:
    """The bump the Unreleased changes call for."""
    body = section(changelog, "Unreleased")
    if body is None:
        raise VersionError(f"CHANGELOG.md has no {UNRELEASED} section")
    # Only headings with at least one entry under them count
    kinds = set()
    for match in re.finditer(r"(?ms)^### (\w+)\s*\n(.*?)(?=^### |\Z)", body):
        if re.search(r"(?m)^\s*[-*] \S", match[2]):
            kinds.add(match[1].lower())
    if not kinds:
        raise VersionError(f"CHANGELOG.md's {UNRELEASED} section lists no changes to release")
    if "removed" in kinds or re.search(r"\bBREAKING\b", body):
        return "major"
    if kinds & {"added", "changed", "deprecated"}:
        return "minor"
    return "patch"


def release_changelog(changelog: str, version: str, date: str) -> str:
    """Move the Unreleased changes under a dated `## [version]` heading, leaving an empty Unreleased section."""
    if section(changelog, version) is not None:
        raise VersionError(f"CHANGELOG.md already has a [{version}] section")
    if UNRELEASED not in changelog:
        raise VersionError(f"CHANGELOG.md has no {UNRELEASED} section")
    return changelog.replace(UNRELEASED, f"{UNRELEASED}\n\n## [{version}] - {date}", 1)


# --- manifests ---------------------------------------------------------------------------------------------------


def pyprojects(root: Path) -> list[Path]:
    return sorted([*root.glob("projects/*/pyproject.toml"), *root.glob("libs/*/pyproject.toml")])


def uv_locks(root: Path) -> list[Path]:
    return sorted([*root.glob("projects/*/uv.lock"), *root.glob("libs/*/uv.lock")])


def _sub(pattern: re.Pattern[str], text: str, version: str) -> str:
    return pattern.sub(lambda m: f"{m[1]}{version}{m[3]}", text)


def found_versions(root: Path = ROOT) -> dict[str, set[str]]:
    """Each versioned file (relative path) and the versions it holds."""
    found: dict[str, set[str]] = {}

    def add(path: Path, versions: list[str]) -> None:
        if versions:
            found[str(path.relative_to(root))] = set(versions)

    for path in pyprojects(root):
        add(path, [m[2] for m in PYPROJECT_VERSION.finditer(path.read_text())])
    for path in uv_locks(root):
        add(path, [m[2] for m in UV_LOCK_LOCAL.finditer(path.read_text())])
    frontend = root / "projects/frontend"
    if (frontend / "package.json").exists():
        add(frontend / "package.json", [json.loads((frontend / "package.json").read_text())["version"]])
    if (frontend / "package-lock.json").exists():
        lock = json.loads((frontend / "package-lock.json").read_text())
        add(frontend / "package-lock.json", [lock["version"], lock["packages"][""]["version"]])
    chart = root / "k8s/helm/nemesis/Chart.yaml"
    if chart.exists():
        add(chart, [m[2] for m in CHART_FIELD.finditer(chart.read_text())])
    return found


def write_version(version: str, root: Path = ROOT) -> list[str]:
    """Write version into VERSION and every manifest; returns the files that changed."""
    parse(version)
    changed = []

    def update(path: Path, text: str) -> None:
        if path.read_text() != text:
            path.write_text(text)
            changed.append(str(path.relative_to(root)))

    version_file = root / "VERSION"
    if not version_file.exists():
        version_file.write_text("")
    update(version_file, f"{version}\n")
    for path in pyprojects(root):
        update(path, _sub(PYPROJECT_VERSION, path.read_text(), version))
    for path in uv_locks(root):
        update(path, _sub(UV_LOCK_LOCAL, path.read_text(), version))
    # npm's own formatting: two-space indents and a final newline
    for name in ("package.json", "package-lock.json"):
        path = root / "projects/frontend" / name
        if path.exists():
            data = json.loads(path.read_text())
            data["version"] = version
            if name == "package-lock.json":
                data["packages"][""]["version"] = version
            update(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    chart = root / "k8s/helm/nemesis/Chart.yaml"
    if chart.exists():
        update(chart, _sub(CHART_FIELD, chart.read_text(), version))
    return changed


def check(root: Path = ROOT) -> list[str]:
    """Every disagreement with VERSION, as messages; empty when all agree."""
    version = read_version(root)
    problems = [
        f"{path} has {', '.join(sorted(versions))}"
        for path, versions in found_versions(root).items()
        if versions != {version}
    ]
    changelog = (root / "CHANGELOG.md").read_text()
    if UNRELEASED not in changelog:
        problems.append(f"CHANGELOG.md has no {UNRELEASED} section")
    if section(changelog, version) is None:
        problems.append(f"CHANGELOG.md has no [{version}] section")
    return problems


# --- commands ----------------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("show", help="print the version")
    commands.add_parser("check", help="fail if a manifest or CHANGELOG.md disagrees with VERSION")
    for name in ("next", "release"):
        command = commands.add_parser(name, help=f"{name}: bump from CHANGELOG.md's Unreleased section")
        command.add_argument("--bump", choices=("auto", *BUMPS), default="auto")
    release = commands.choices["release"]
    release.add_argument(
        "--date",
        # timezone.utc, not datetime.UTC: the versions hook runs under the system python3, which may be 3.10
        default=datetime.datetime.now(datetime.timezone.utc).date().isoformat(),  # noqa: UP017
        help="the release date (YYYY-MM-DD, default today in UTC)",
    )
    commands.add_parser("set", help="write a version everywhere").add_argument("version")
    commands.add_parser("notes", help="print a release's CHANGELOG.md section").add_argument("version", nargs="?")
    args = parser.parse_args(argv)

    try:
        changelog_path = root / "CHANGELOG.md"
        if args.command == "show":
            print(read_version(root))
        elif args.command == "check":
            problems = check(root)
            for problem in problems:
                print(f"version {read_version(root)} (VERSION): {problem}", file=sys.stderr)
            if problems:
                print("Fix with: tools/version.py set $(cat VERSION)", file=sys.stderr)
                return 1
        elif args.command in ("next", "release"):
            changelog = changelog_path.read_text()
            bump = unreleased_bump(changelog) if args.bump == "auto" else args.bump
            version = bumped(read_version(root), bump)
            if args.command == "release":
                changelog_path.write_text(release_changelog(changelog, version, args.date))
                write_version(version, root)
            print(version)
        elif args.command == "set":
            for path in write_version(args.version, root):
                print(f"updated {path}")
        elif args.command == "notes":
            version = args.version or read_version(root)
            body = section(changelog_path.read_text(), version)
            if body is None:
                raise VersionError(f"CHANGELOG.md has no [{version}] section")
            print(body.strip())
    except VersionError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
