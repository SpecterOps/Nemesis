# Versioning and Releases

Nemesis has one [SemVer](https://semver.org) version, `MAJOR.MINOR.PATCH`, for the whole platform. This file is for
contributors and coding agents (`AGENTS.md` links it); it is not part of the documentation site (mkdocs publishes only
`docs/`).

## Where the version lives

The repo-root `VERSION` file is the source. `tools/version.py` writes it into:

- every `pyproject.toml` under `projects/` and `libs/`, and the local packages' versions in each `uv.lock`
- the frontend's `package.json` and `package-lock.json`
- the Helm chart's `version` and `appVersion` (`k8s/helm/nemesis/Chart.yaml`)

The CLI (`projects/cli`) takes its version from the release tag (hatch-vcs). web-api reports the version from its
package metadata. Never edit these versions by hand: the `versions` prek hook fails when any disagrees with `VERSION`.

## What is compatible

Nemesis has no data migrations: upgrading is a fresh deploy, and data is not kept across releases. The version
therefore does not promise data compatibility. It promises that what users build on keeps working: their
configuration, their scripts and clients, and their deployment.

### Major: users must change something to keep working

- **REST API**: a route, field or status code removed, renamed or changed in meaning.
- **Data API** (`/api/data`): a listed table, or a column of one, removed, renamed or retyped. The list routes take
  their fields from the database's columns, so this is how a schema change becomes breaking.
- **CLI and connectors**: a command, flag or output removed, or its behaviour changed.
- **Settings** (`nemesis.toml`, `env.example`, Helm `values.yaml`): a setting renamed, removed or newly required, or a
  default changed so that behaviour changes. Every setting is required and listed in `env.example`, so a new setting is
  major unless the CLI and the Helm chart fill it in.
- **Images and deployment**: an image renamed, a port or route moved, a host requirement raised (Docker or Kubernetes
  version, CPU architecture).
- **Permissions**: a role or permission removed or narrowed.
- **Findings and alerts**: a finding type or an alert payload's shape changed, where scripts or alert consumers read it.

### Minor: something new, and existing use keeps working

- A new listed table or nullable column (existing `/api/data` requests still work).
- A new route or field, CLI command or flag, enrichment module or parser, or finding type.
- A new optional setting that has a default.
- A deprecation: the old way still works and logs a warning.

### Patch: no interface changes

- Bug and security fixes, faster code, dependency and base-image updates.
- Internal changes users don't touch: indexes, Dapr app IDs and topology, RabbitMQ queues, sidecar configuration,
  refactors.

### Gray areas

- **Schema changes**: a new table or nullable column is minor. Renaming, dropping or retyping a column, or a new
  constraint that rejects data clients write today, is major.
- **Security fixes** that must remove or narrow something are major: mark the entry `BREAKING` under Security.
- **Changed extraction or parsing output** (for example DPAPI or Chromium data) that makes re-collection or
  re-enrichment worthwhile: say so in the entry, whatever the bump.

## Recording changes

Every user-visible change gets an entry under `## [Unreleased]` in `CHANGELOG.md`, under one of the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) headings. The release bump follows the headings that have
entries:

| Unreleased has                                        | Release |
|-------------------------------------------------------|---------|
| `### Removed`, or any entry containing `BREAKING`     | major   |
| `### Added`, `### Changed` or `### Deprecated`        | minor   |
| only `### Fixed`, `### Security` or `### Development` | patch   |

So:

- Put only user-visible removals under Removed; dropping something internal is Changed or Fixed.
- Keep entries short and about what users see. Changes to tooling, tests, type checks, hooks and the dev
  environment go under `### Development`, last in the section.
- A breaking change under Changed, Fixed or Security must contain `BREAKING`, for example
  `- BREAKING: OIDC_ISSUER is renamed OIDC_ISSUER_URL`. Otherwise the release comes out minor or patch.

## Releasing

Run the **Release** workflow (GitHub Actions, on `main`). With `auto` it bumps as above; `patch`, `minor` or `major`
override it. It then dates the Unreleased section as `## [X.Y.Z] - YYYY-MM-DD`, writes the version everywhere, commits
`Release vX.Y.Z`, tags `vX.Y.Z`, creates the GitHub release from that changelog section and builds the release-tagged
images (which `nemesis init` pins).

Locally:

```bash
python3 tools/version.py next     # the version the next release gets
python3 tools/version.py check    # every manifest agrees with VERSION
python3 tools/version.py --help   # the rest: show, set, release, notes
uvx pytest tools/tests            # its tests
```
