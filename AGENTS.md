# Repository Guidelines

## File Restrictions

**NEVER read, open, or access `.env` files under any circumstances.** This includes:
- `.env`
- `.env.local`
- `.env.development`
- `.env.production`
- Any file matching the pattern `.env*`

If you need environment variable information, refer to `env.example` instead.

The one exception is `dev.env` in the repo root: the settings file agents use for their own deployments (see "Agent deployments" below). It holds only generated, throwaway secrets.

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

# Start development environment (always builds; code reloads from the mounts, and a background
# `docker compose watch` rebuilds a service when its dependencies or Dockerfile change)
./tools/nemesis-ctl.sh start dev
# ... with an account per role (admin:admin, support:support, pm:pm, manager:manager, operator:operator,
# lead:lead) and example projects for trying them
./tools/nemesis-ctl.sh start dev --seed

# Stop services (use same flags as start)
./tools/nemesis-ctl.sh stop prod --monitoring --llm

# Stop and remove volumes
./tools/nemesis-ctl.sh clean prod --monitoring --llm

# Only some services (and their Dapr sidecars): rebuild and recreate, stop, or remove with the volumes only they use
./tools/nemesis-ctl.sh start prod --build frontend web-api
./tools/nemesis-ctl.sh stop prod web-api
./tools/nemesis-ctl.sh clean prod frontend

# Use another settings file than .env, for every action (or set NEMESIS_ENV_FILE; the flag wins)
./tools/nemesis-ctl.sh start prod --build --env-file /path/to/dev.env
```

### Agent deployments (`dev.env`)

Agents deploy with their own settings file, `dev.env` in the repo root, never with `.env`:

```bash
# Refresh it after env.example changed (or create it): a copy of env.example. The first start fills in the secrets.
cp env.example dev.env && chmod 600 dev.env

# Wipe, then build and start from the working tree. Pass the same --env-file (and profiles) to every action.
./tools/nemesis-ctl.sh clean prod --env-file dev.env
./tools/nemesis-ctl.sh start prod --build --env-file dev.env
```

- `dev.env` is kept in the repo. Its secrets are generated for local development only: never reuse them, or the file, for a real deployment.
- Always start with `--build`. Without it, `start prod` runs the published images instead of the working tree.
- To redeploy a change to a few services in a running stack, name them: `./tools/nemesis-ctl.sh start prod --build --env-file dev.env web-api`. Running `docker compose up` by hand fails: the tools derive settings compose needs.
- Wipe (`clean`) before the first start with a new or refreshed `dev.env`: Postgres and RabbitMQ keep the passwords they were first started with.
- Run one deployment at a time.
- The first administrator's username and password are `NEMESIS_USER` and `NEMESIS_PASSWORD` in `dev.env`.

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

[prek](https://prek.j178.dev) runs the hooks in `prek.toml`. `tools/install_dev_env.sh` installs them; otherwise run `uvx prek install` once per clone (it installs both stages).
- **pre-commit**, on the staged files: ruff, tombi, cfn-lint for the CloudFormation templates in `k8s/aws`, ESLint for `projects/frontend` (needs `npm ci` there), file hygiene (whitespace, final newlines, JSON/YAML/TOML syntax, private keys, large files) and the version check.
- **pre-push**, for the projects the push changes: the frontend's `tsc` type check and typed ESLint run (`npm run lint:types`: unhandled promises), and `ty` for each changed Python project.

Warnings fail like errors: ESLint runs with `--max-warnings=0` and each project's ty config sets `error-on-warning`, so fix them rather than commit or push past them. `uvx prek run --all-files` runs the pre-commit hooks over the repo, as CI does (`.github/workflows/prek.yml`, which also runs ty and leaves ESLint and tsc to `frontend-lint.yml`); add `--hook-stage pre-push` for the type checks. Keep its ruff and tombi revs in step with `tools/lint.sh`.

Secret guards (`prek.toml`): the commit hook refuses an added line that looks like an OpenAI/LiteLLM key (`sk-` and 20 or more letters, digits, `_` or `-`; placeholders such as `sk-...` pass) or an AWS credential (access key id, secret access key or session token next to its name, Amazon Bedrock API key; AWS's `...EXAMPLE` values pass), and `tools/check-secret-patterns.sh --tree` checks every tracked file. A local denylist adds your own strings (a real hostname, a key): one per line, `#` comments allowed, in `$(git rev-parse --git-path info/secret-denylist)`, a file inside `.git/` that can never be committed. The pre-commit hook checks the staged lines and the pre-push hook every commit being pushed; neither prints the string, only the file and line (or commit). Without the file the check passes. `tools/check-secret-denylist.sh --history` scans every commit of every ref on demand, reporting commit ids. Their tests are in `tools/tests` (`uvx pytest tools/tests`).

### Frontend Tests & Types

`projects/frontend` tests run with Vitest: `npm test`. Put a test next to its module as `*.test.js`; a component test is a `*.test.jsx` whose first line is `// @vitest-environment jsdom`, renders with Testing Library and stubs the API with `vi.mock('@/utils/api', …)` (see `FileViewer/FileViewer.test.jsx`). `npm run typecheck` runs tsc in full `strict` mode over `src`: give functions and props JSDoc types (`unknown` and narrowing for unchecked data, `any` only with a comment saying why), and for a library without its own types install its `@types/` package rather than declaring it by hand.

### Versioning & Releases

Nemesis has one SemVer version, in the repo-root `VERSION` file; `tools/version.py` writes it into every manifest (never edit those versions by hand). **Read [.agents/versioning.md](./.agents/versioning.md) before recording a change in `CHANGELOG.md`**: it says what is a major, minor or patch change (API, GraphQL and schema, CLI, settings, deployment) and how the changelog headings choose the release bump.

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
- **Database tests.** Tests that need a real PostgreSQL (row-level security, the MCP tools' SQL, the agents, housekeeping, alerting, import services' and `common` tables) skip unless their variable is set: `NEMESIS_TEST_POSTGRES_URL` and `NEMESIS_TEST_POSTGRES_API_URL` (the database owner, and `nemesis_api`), `NEMESIS_TEST_POSTGRES_DSN`, `NEMESIS_AGENTS_TEST_POSTGRES_DSN`, `NEMESIS_ALERTING_TEST_POSTGRES_DSN`, `NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN`, `NEMESIS_DPAPI_TEST_POSTGRES_DSN`; the service-side queries log in as the service's own role with `NEMESIS_TEST_POSTGRES_SERVICE_DSN` (web_api `nemesis_web`, file_enrichment, `file_enrichment_modules` and `common` `nemesis_enrichment`, document_conversion `nemesis_conversion`), `NEMESIS_HOUSEKEEPING_TEST_SERVICE_DSN` and `NEMESIS_DPAPI_TEST_SERVICE_DSN`, and `test_db_bootstrap.py` takes `NEMESIS_TEST_POSTGRES_BOOTSTRAP_DSN` (its docstring says how). Run a throwaway Postgres 18 as Compose does: the postgres image with `infra/postgres` mounted at `/docker-entrypoint-initdb.d` and a `NEMESIS_<NAME>_DB_PASSWORD` for every role, then point the variables at it; each test file's docstring says which it takes. CI (`.github/workflows/database-tests.yml`) does this for `web_api`, `agents`, `housekeeping`, `alerting`, `file_enrichment`, `document_conversion`, `libs/common`, `file_enrichment_modules`, `file_linking` and `nemesis_dpapi`, with `NEMESIS_TEST_POSTGRES_REQUIRED=1` and `-p pytest_postgres_required` (`tools/pytest_postgres_required.py`, run with `PYTHONPATH=tools`): a database test that would skip, or a project with none, fails the job. Use the same two settings locally to prove the database tests run.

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
├── archive_worker/ # Isolated archive/disk image extraction (Dapr activities for file_enrichment)
├── folder_watcher/ # Imports the containers dropped into the mounted folder (via file_enrichment)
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

### Parsing XML

XML from collected files is hostile input. **Read [.agents/xml-parsing.md](./.agents/xml-parsing.md) before writing or changing code that parses XML**: use `defusedxml`, and account for entity, DTD, size and nesting attacks.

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
- Scrollbars all look like the navigation's: `index.css` styles every one, and Monaco editors take `theme={editorTheme(isDark)}` and `EDITOR_SCROLLBAR` (`src/utils/editorTheme.js`). Don't style a scrollbar anywhere else; `src/scrollbars.test.js` checks.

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
