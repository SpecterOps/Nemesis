# Repository Guidelines

## File Restrictions

**NEVER read, open, or access `.env` files under any circumstances.** This includes:
- `.env`
- `.env.local`
- `.env.development`
- `.env.production`
- Any file matching the pattern `.env*`

If you need environment variable information, refer to `env.example` instead.

## Project Overview

Nemesis is an open-source, centralized data processing platform (v2.0) that ingests, enriches, and enables collaborative analysis of files collected during offensive security assessments. Built on Docker with Dapr integration, it functions as an "offensive VirusTotal."

## Project Structure & Module Organization

Nemesis is organized as a multi-service monorepo:
- `projects/`: deployable services (for example `web_api`, `file_enrichment`, `frontend`, `agents`), each typically with its own `pyproject.toml` and `tests/`.
- `libs/`: shared Python libraries (`common`, `file_linking`, `nemesis_dpapi`, `file_enrichment_modules`).
- `infra/`: Docker, Dapr, Traefik, and observability configuration.
- `tools/`: repo-level developer scripts (`install_dev_env.sh`, `lint.sh`, `test.sh`, `nemesis-ctl.sh`).
- `docs/`: MkDocs content and generated API documentation assets.

## Common Commands

### Running Nemesis

```bash
# Start production services
./tools/nemesis-ctl.sh start prod

# Start with monitoring and LLM support
./tools/nemesis-ctl.sh start prod --monitoring --llm

# Start development environment (always builds)
./tools/nemesis-ctl.sh start dev

# Stop services (use same flags as start)
./tools/nemesis-ctl.sh stop prod --monitoring --llm

# Stop and remove volumes
./tools/nemesis-ctl.sh clean prod --monitoring --llm
```

### Development Setup

```bash
# Install all uv dependencies across projects
./tools/install_dev_env.sh

# Install dependencies for a single project
cd projects/web_api && uv sync
```

### Package Management

For adding, upgrading, or removing packages, use the `managing-packages` skill (`.claude/skills/managing-packages.md`).

### Linting & Formatting (Ruff)

Run linting/formatting after each fix/change.
```bash
# Check all Python code (configured in root pyproject.toml)
uvx ruff@0.17.6 check . --fix

# Format code
uvx ruff@0.17.6 format .

# Check specific project
cd projects/web_api && uvx ruff@0.17.6 check . --fix
```

TOML files are formatted and linted with [tombi](https://github.com/tombi-toml/tombi) (settings in `tombi.toml`): `uvx tombi@1.11.4 format && uvx tombi@1.11.4 lint . nemesis.toml.example`. `nemesis.toml.example` is only linted, to keep its hand-aligned comments; edit `EXAMPLE_CONFIG` in `projects/cli/nemesis_cli/ctl/config.py` and keep the two identical.

### Git Hooks (prek)

[prek](https://prek.j178.dev) runs the hooks in `prek.toml` on each commit: ruff, tombi, file hygiene (whitespace, final newlines, JSON/YAML/TOML syntax, private keys, large files) and the version check. `tools/install_dev_env.sh` installs them; otherwise run `uvx prek install` once per clone. `uvx prek run --all-files` checks the whole repo, as CI does (`.github/workflows/prek.yml`). Keep its ruff and tombi revs in step with `tools/lint.sh`.

### Versioning & Releases

Nemesis has one [SemVer](https://semver.org) version, `MAJOR.MINOR.PATCH`, in the repo-root `VERSION` file. `tools/version.py` writes it into every `pyproject.toml` under `projects/` and `libs/` (and the local packages' versions in each `uv.lock`), the frontend's `package.json`/`package-lock.json` and the Helm chart's `version`/`appVersion`; the CLI takes its version from the release tag. Never edit those versions by hand: the prek hook fails when any disagrees with `VERSION`.

- Record every user-visible change under `## [Unreleased]` in `CHANGELOG.md`, under Added, Changed, Deprecated, Removed, Fixed or Security. The release bump follows these headings: Removed (or an entry marked `BREAKING`) is a major release, Added, Changed or Deprecated a minor one, only Fixed or Security a patch.
- To release, run the **Release** workflow (Actions, on `main`). It bumps the version (`auto`, or a chosen bump), dates the changelog section, commits `Release vX.Y.Z`, tags `vX.Y.Z`, creates the GitHub release from the changelog and builds the release-tagged images.
- `python3 tools/version.py next` shows the next version; `tools/version.py --help` lists the rest. Its tests: `uvx pytest tools/tests`.

### Type Checking (ty)

Each project configures [ty](https://github.com/astral-sh/ty) under `[tool.ty]` in its `pyproject.toml`. Suppress false positives with `# ty: ignore[rule-name]`. ty's `missing-direct-dependency` rule needs uv 0.12.3 or newer (`uv self update`): import only packages your project declares as dependencies.
```bash
# Type check one project
cd projects/web_api && uv run ty check

# Ruff + ty across every project
./tools/lint.sh
```

### Testing

```bash
# Run tests for a specific project
cd projects/file_enrichment && uv run pytest tests/

# Run single test file
cd projects/web_api && uv run pytest tests/test_specific.py

# Run specific test
cd projects/web_api && uv run pytest tests/test_file.py::test_function_name
```

### Docker Commands

Information about building dev/prod container images can be found in the [docker compose docs](./docs/docker_compose.md).

General instructions for dev docker containers/images:
```bash
# View logs for a service
docker compose logs -f web-api

# Rebuild after changing a service: rebuilds every image from cache and recreates only the containers that changed
# (a service and its -dapr sidecar together); add the profiles the stack runs with (--monitoring, --llm)
./tools/nemesis-ctl.sh start dev --build
```

**Note:** Don't run `docker compose up` directly. compose.yaml requires settings that only the start scripts (`tools/nemesis-ctl.sh`, the nemesis CLI) derive at start: each service's S3 keys, `S3_PROXY_URL` and the Dapr sidecars' `DAPR_TRUST_ANCHORS`. Without them compose refuses to start, naming the missing setting. Services using Dapr (file-enrichment, web-api, alerting, etc.) have a companion `-dapr` sidecar container; the start scripts recreate both when either changes.

## Testing Guidelines

- **Write tests for every new feature.** New functionality must include tests before it is considered complete.
- **Cover both happy path and unhappy path cases.** Tests should verify correct behavior with valid inputs (positive cases) and proper error handling with invalid inputs, missing data, edge cases, and failure conditions (negative cases).
- **Mock external services.** Do not make real calls to external dependencies (Dapr, SeaweedFS, PostgreSQL, RabbitMQ, etc.) in unit tests. Use mocks or fakes to isolate the code under test.

## Architecture

### Tech Stack
- **Python 3.13** with uv for dependency management
- **FastAPI** for REST services
- **React 18 + Vite + TypeScript** for frontend
- **PostgreSQL** for database
- **Dapr** for pub/sub, workflows, secrets, and service invocation
- **RabbitMQ** for message queue
- **SeaweedFS** for object storage
- **Traefik** for reverse proxy

### Directory Structure

```
projects/           # Microservices
├── web_api/        # FastAPI REST gateway (port 8000)
├── file_enrichment/# File analysis orchestration with Dapr workflows
├── document_conversion/ # Text extraction, PDF conversion
├── cli/            # Command-line file submission tool
├── frontend/       # React web UI
├── alerting/       # Apprise-based notification service
├── housekeeping/   # Cleanup/retention service
├── agents/         # AI-powered alert triage
├── dotnet_service/ # .NET assembly analysis service
├── titus_scanner/  # Secret scanning with Titus
├── velociraptor_connector/ # Velociraptor integration
└── ...

libs/               # Shared Python libraries
├── common/         # DB connections, logging, models, Dapr wrappers
├── file_enrichment_modules/ # 20+ enrichment module implementations
├── chromium/       # Chrome/Edge data extraction
├── file_linking/   # File association logic
└── nemesis_dpapi/  # Windows DPAPI credential handling

infra/              # Infrastructure configuration
├── dapr/           # Dapr components and workflows
├── postgres/       # Database schema (01-schema.sql)
├── grafana/        # Monitoring dashboards
└── ...
```

### Data Flow
1. Files uploaded via **web_api** or **cli** → stored in **SeaweedFS**
2. **file_enrichment** receives file events via Dapr pub/sub
3. Dapr workflow orchestrates enrichment modules in parallel
4. Results written to **PostgreSQL**, findings published for alerting
5. **frontend** displays results via Hasura GraphQL

### Key Configuration
- Root `pyproject.toml`: Ruff linting config (line-length: 120, Python 3.12)
- `.env`: Passwords, URLs, feature flags (copy from `env.example`)
- `infra/postgres/01-schema.sql`: Database schema

### Adding Enrichment Modules

New file enrichment modules go in `libs/file_enrichment_modules/`. Each module implements a standard interface for detecting applicable files and extracting data.

## Skills

Repo-local skills live under `.claude/skills/`.
- `enrichment-module-builder`: the guided workflow for new enrichment modules.
- `managing-packages`: adding, upgrading, removing, or syncing Python dependencies.
- `addressing-dependabot`: working through Dependabot alerts.

## Coding Style & Naming Conventions
- Python version target is 3.13 (`>=3.13,<3.14` in project manifests).
- Follow root Ruff config: 4-space indentation, 120-char line length, double quotes, and sorted imports.
- Naming: Python modules/functions `snake_case`, classes `PascalCase`, constants `UPPER_SNAKE_CASE`.
- In frontend code, keep component filenames `PascalCase` under `projects/frontend/src/components`.

## Commit Guidelines
- Match existing commit style: short, imperative subjects like `fix docs`, `bump deps`, `linting, lint+test scripts`; optional issue/PR refs (for example `(#100)`).

### Kubernetes (k3d / k3s) Deployment

See [k8s/README.md](./k8s/README.md) and [docs/kubernetes.md](./docs/kubernetes.md) for full documentation.

```bash
# Setup cluster — choose one:
./k8s/scripts/setup-cluster-k3d.sh   # k3d (k3s-in-Docker, local dev)
./k8s/scripts/setup-cluster-k3s.sh   # k3s (native, VMs/bare-metal)

# Deploy with pre-built images
./k8s/scripts/deploy.sh install

# Build locally and deploy (k3d only)
./k8s/scripts/deploy.sh install --build

# Check status
./k8s/scripts/deploy.sh status

# Verify deployment
./k8s/scripts/verify.sh

# Teardown — match the setup method used:
./k8s/scripts/teardown-cluster-k3d.sh   # k3d
./k8s/scripts/teardown-cluster-k3s.sh   # k3s
```

Helm chart is at `k8s/helm/nemesis/`. Configuration in `values.yaml`. KEDA autoscales `file-enrichment` and `document-conversion` based on RabbitMQ queue depth.

## Configuration Tips
- Do not commit secrets; keep `.env` local and derive it from `env.example`.
- When changing runtime topology, update related `compose*.yaml` and `infra/*` files in the same commit.
- For k8s changes, update the Helm chart under `k8s/helm/nemesis/` and test with `./k8s/scripts/deploy.sh install --dry-run`.
