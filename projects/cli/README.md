# Nemesis CLI

A command-line interface for the Nemesis platform that provides file submission, monitoring, and C2 connector functionality.

## Purpose

This CLI tool serves as the primary interface for uploading files to Nemesis, monitoring directories for new files, and synchronizing data from C2 frameworks like Mythic, Cobalt Strike and Outflank.

## Features

- **File submission**: Upload single files or entire directories to Nemesis
- **Directory monitoring**: Real-time monitoring of folders for new files
- **C2 connectors**: Synchronize data from Mythic, Cobalt Strike and Outflank C2 frameworks
- **Stress testing**: Load testing capabilities for the Nemesis API
- **Module testing**: Execute file enrichment modules standalone for development

## Installing

The CLI is a self-contained Python package (`specterops-nemesis`, Python 3.13+) with no native build steps. It
installs a single `nemesis` command:

```bash
pipx install "git+https://github.com/SpecterOps/Nemesis#subdirectory=projects/cli"   # or: uv tool install ...
pip install ./projects/cli                                                         # from a checkout
```

The connectors and `submit`/`monitor` work anywhere. `nemesis start|stop|clean` work in a Nemesis checkout or, for
prod from the prebuilt images, in a deployment made by `nemesis init` (no checkout needed):

```bash
nemesis init                # writes compose.yaml, nemesis.toml and the mounted config to ~/.local/share/nemesis
nemesis start prod          # from any directory; pulls the images released with this CLI version
nemesis init --upgrade      # after upgrading the CLI: replaces the files, keeps nemesis.toml, the secrets and the TLS certificate
```

See [Deploying without a checkout](#deploying-without-a-checkout).

## Commands

### submit
Upload files or directories to Nemesis for processing.

**Key options:**
- `-r, --recursive`: Process subdirectories recursively
- `-w, --workers`: Number of concurrent upload threads (default: 10)
- `-j, --project`: Project to submit to (required), by name or id: it must exist in Nemesis and the token must reach it. A name is looked up once (`GET /api/projects?name=`, case-insensitive); uploads carry the project's id
- `-t, --token`: Nemesis API token (read from `NEMESIS_API_TOKEN`; default: the sign-in `nemesis login` kept for `--host`)
- `-f, --file`: Submit one file instead of PATHS (works with `--container`)
- `--agent-id`: Agent identifier for tracking uploads

### monitor
Monitor a directory for new files and automatically submit them to Nemesis.

**Key options:**
- `-j, --project`: Project to submit to (required), by name or id, checked and resolved to its id once before monitoring starts
- `-s, --source`: Where the files come from (e.g. `host://WS01`)
- `--only-monitor`: Skip existing files, only watch for new ones
- `-w, --workers`: Number of threads for initial submission

### start / stop / clean (deploying Nemesis)
Python versions of `tools/nemesis-ctl.sh` that take the same arguments and run the same `docker compose` commands.
The bash script still works but is deprecated (it prints a warning) and will be replaced by this CLI in a future
release. Two things differ:
- **Configuration.** The CLI is configured by `nemesis.toml` only (see [Configuration](#configuration)); the script
  by `.env` (from `env.example`). Both list every setting with the same defaults. The CLI keeps just its generated
  secrets in `.env`, creating it on the first start, so both tools share the secrets of a checkout; any other setting
  `.env` gives is not used by the CLI (`start` names the ones that differ from `nemesis.toml`).
- **File-enrichment replicas.** In prod, `start` runs extra file-enrichment replicas on machines with enough CPUs
  (see below); with one replica the commands are identical.

```bash
cd projects/cli
uv run nemesis start prod --monitoring --llm   # same as ./tools/nemesis-ctl.sh start prod --monitoring --llm
uv run nemesis stop prod --monitoring --llm
uv run nemesis clean dev
uv run nemesis status prod                      # docker compose ps
uv run nemesis logs -e prod -f web-api          # docker compose logs
uv run nemesis start prod --dry-run             # print the commands, change nothing
uv run nemesis start prod --wait                # block until every service is healthy
uv run nemesis start prod --build frontend      # rebuild and recreate only the frontend
uv run nemesis stop web-api                     # web-api and its sidecar, in the configured environment
```

Service names (compose's: `web-api`, `frontend`, `file-enrichment`, ...) after the environment limit `start`, `stop`
and `clean` to those services and their companions: each one's Dapr sidecar (`web-api-dapr`) and file-enrichment's
replicas. The other containers are left alone. `clean` removes their containers and the named volumes no other service
uses; an unknown name fails before anything runs and lists the valid ones. Without an environment, the first name is a
service and the environment comes from the settings. See [Acting on some services
only](../../docs/docker_compose.md#acting-on-some-services-only).

`start` shows docker's own progress (builds, pulls, container start) as it happens, and returns once
the containers are started. With `--wait` (or `wait = true` in `nemesis.toml`) it then polls
`docker compose ps` and prints a line such as `24/31 ready; waiting on: web-api (starting)` whenever
it changes. A service counts as ready when it is healthy, running without a healthcheck, or a one-shot
init container that exited 0. It exits non-zero as soon as a service exits with an error, or after
`--wait-timeout` seconds (default 600). This is not `docker compose up --wait`, which fails on the
one-shot init containers (such as `scheduler-init`) even when they succeed.

The checkout or deployment is `--project-dir` (or `$NEMESIS_PROJECT_DIR`), else the first found of: the current
directory or a parent, the checkout the CLI is installed from (an editable install), and the default deployment
(`$XDG_DATA_HOME/nemesis`, i.e. `~/.local/share/nemesis`) once `nemesis init` has created it.

#### Deploying without a checkout
The wheel carries everything a prod deployment reads from the repo: `compose.yaml`, `env.example` (for its list of
secrets), and each file `compose.yaml` bind-mounts (Dapr components, Traefik and Postgres config, entrypoint scripts).
Only files git tracks are bundled, never a generated `.env` or TLS key. `nemesis init` writes them to a deployment
directory, with a `nemesis.toml` (mode 0600) to edit:

```bash
nemesis init                                   # ~/.local/share/nemesis (mode 0700)
nemesis init --project-dir /opt/nemesis        # or anywhere else (also $NEMESIS_PROJECT_DIR)
nemesis start prod --monitoring --llm          # the secrets (.env) and TLS certificate are generated on first start; later starts add missing secrets
nemesis config show --secrets                  # the settings, and the generated password of the first administrator
                                               # (NEMESIS_USER / NEMESIS_PASSWORD: sign in with it, then add users and projects under Settings > Accounts and Settings > Projects)
```

In a deployment:
- Only `prod` from prebuilt images works; `dev` and `--build` need a checkout.
- The images are pinned to the release that wrote the files: `nemesis init` from CLI 2.2.3 writes
  `image_tag = "v2.2.3"` in `nemesis.toml`'s `[deploy]` table, so they always match them. A development build of the
  CLI writes `"latest"`. Change `image_tag` (or set `$NEMESIS_IMAGE_TAG`) to run other images.
- `start` warns when the files are from a different version than the CLI. `nemesis init --upgrade` then rewrites
  them, and moves `image_tag` to the new release unless you changed it: `nemesis.toml`, `.env`, the TLS certificate
  and other files of your own are kept, and a bundled file you edited is saved as `<name>.local` before it is
  replaced. There is no data migration between versions; see the release notes.

The CLI's Docker image is built without the repo, so it has no bundle and its `nemesis init` explains that.

#### File-enrichment replicas (prod)
One file-enrichment process uses at most about one core, so on larger machines `start prod` runs several
file-enrichment containers, each with its own Dapr sidecar under the same app ID, and they share the work. By
default the count follows the CPUs: 1 replica up to 5 CPUs, 2 at 6-7, 3 at 8-9, and 4 from 10. On 8 CPUs, 3 replicas
processed a benchmark of ~1000 files 41% faster than 1 (2 replicas: 31%); beyond that Postgres becomes the limit.

```bash
uv run nemesis start prod                           # "File enrichment: 3 replicas, ... (sized for 8 CPUs)"
uv run nemesis start prod --enrichment-replicas 1   # one instance, exactly as tools/nemesis-ctl.sh runs it
NEMESIS_CPUS=4 uv run nemesis start prod            # size as if the host had 4 CPUs (e.g. on a shared host)
```

The count comes from `--enrichment-replicas` (or `$NEMESIS_ENRICHMENT_REPLICAS`), then `enrichment_replicas` in
`nemesis.toml`, then `auto`. The extra services (`file-enrichment-2`, `file-enrichment-2-dapr`, ...) are written to a
compose override under `~/.local/state/nemesis/deployments/` that `stop`, `clean`, `status` and `logs` include too.
Starting every service with fewer replicas removes the extra ones. Dev always runs one instance. Stop a deployment with replicas
using `nemesis stop`: `tools/nemesis-ctl.sh stop` doesn't know about them.

Every setting of a deployment lives in `nemesis.toml`: how it is run (environment, profiles, `--build`, so `stop` and
`clean` always match what `start` used), and every service setting `env.example` lists for the bash script (log
levels, worker counts, egress allowlists, symbol stores, the object store, ...), with the same defaults.
`nemesis.toml.example` at the repo root lists them all, uncommented; copy it to `nemesis.toml` (git-ignored), or let
`uv run nemesis config init` write the same file there (`--user` writes `~/.config/nemesis/nemesis.toml` instead). A
key you remove keeps its default. See [Configuration](#configuration) for how files, environment variables and flags
combine; `--no-<profile>` turns off a profile a file or variable enables.

```toml
[deploy]
environment = "prod"
profiles = ["monitoring", "llm"]
wait = true               # start: wait until services are healthy

[logging]
level = "DEBUG"

[egress]
llm = ["bedrock-runtime.us-east-1.amazonaws.com"]

[secrets]
aws_access_key_id = "..."        # secrets are generated into .env unless set here
aws_secret_access_key = "..."
```

`uv run nemesis config show` (with the same arguments as `start`) prints each setting and where it came from;
`--secrets` adds the secrets, such as the generated login password.

### Configuration

Every CLI setting follows one precedence, highest first ([Twelve-Factor](https://12factor.net/config) style, with
[XDG](https://specifications.freedesktop.org/basedir-spec/latest/) paths on both Linux and macOS):

1. command-line flags
2. environment variables
3. config files, merged key by key (a key a higher file doesn't set keeps the lower file's value)
4. built-in defaults

For `start`/`stop`/`clean`/`status`/`logs`, the `nemesis.toml` files are, highest first: `--config` / `$NEMESIS_CONFIG`,
`<checkout>/nemesis.toml`, `$XDG_CONFIG_HOME/nemesis/nemesis.toml` (default `~/.config/...`), then
`$XDG_CONFIG_DIRS/nemesis/nemesis.toml` (default `/etc/xdg/...`). Their environment variables:

| Setting | Variable |
|---|---|
| `deploy.environment` | `NEMESIS_ENVIRONMENT` |
| `deploy.profiles` | `NEMESIS_PROFILES` (comma-separated) |
| `deploy.build`, `deploy.wait` | `NEMESIS_BUILD`, `NEMESIS_WAIT` (`true`/`false`) |
| `deploy.wait_timeout` | `NEMESIS_WAIT_TIMEOUT` |
| `deploy.enrichment_replicas` | `NEMESIS_ENRICHMENT_REPLICAS` |
| `deploy.phoenix_enabled` | `PHOENIX_ENABLED` |
| `egress.<role>`, `egress.ports` | `EGRESS_PROXY_<ROLE>_ALLOW`, `EGRESS_PROXY_ALLOWED_PORTS` (comma-separated) |
| `symbols.stores` | `SYMBOL_STORES` (JSON) |
| every other key | the variable `env.example` gives it (e.g. `logging.level`: `LOG_LEVEL`; lists comma-separated) |

`NEMESIS_CONFIG` and `NEMESIS_PROJECT_DIR` pick the file and the checkout. An empty variable counts as unset, except
for a setting that may be empty (an `EGRESS_PROXY_*_ALLOW` one allows nothing, an empty `TIKA_USE_OCR` turns OCR
off). A bad value fails with the file or variable named. A variable that
looks meant for Nemesis but isn't read as written gets a warning before the command runs: an old name
(`MYTHIC_SYNC_*`), a single underscore where nested keys need `__`, the wrong case, or a near-miss typo, each with the
name to use instead.

The connectors read their YAML file (`-c`) the same way: `NEMESIS_MYTHIC__`, `NEMESIS_OUTFLANK__` or
`NEMESIS_COBALTSTRIKE__` followed by the setting's keys joined by `__` overrides it (e.g.
`NEMESIS_MYTHIC__DB__PATH=/state`, `NEMESIS_OUTFLANK__NEMESIS__MAX_FILE_SIZE=500000000`; lists and tables as JSON), and
`--ignore-cert-errors` overrides both. Connector state defaults to `$XDG_STATE_HOME/nemesis/connectors`
(`~/.local/state/...`).

### Connector startup checks

Normal C2 connector runs (Mythic, Outflank, and Cobalt Strike) check Nemesis at
`/api/system/health` before connecting to their C2 server. The check uses the
configured Nemesis credentials and certificate validation setting. Its timeout is
`conn_timeout_sec` for Cobalt Strike and Outflank, and `networking.timeout_sec`
for Mythic.
Mythic then validates its GraphQL login, current operation, and `filemeta` access
before opening its durable discovery stream. Transient Mythic session failures
reconnect after 1, 2, 4, 8, 16, then 30 seconds; a session healthy for at least
60 seconds resets that delay. Authentication, authorization, schema, and database
failures stop the connector with a nonzero exit status.

If Nemesis is unreachable, rejects authentication, returns an invalid response,
or reports an unhealthy status, the connector logs the failure and exits with status 1.

Connector uploads use one pooled async Nemesis client per run, shared by the
startup health check and file processors. At most four uploads run concurrently.
Connection establishment and pool waits use the connector's configured timeout;
upload reads and writes allow up to 520 seconds of inactivity. Only connection
establishment failures are retried, up to three attempts with one- and two-second
delays. HTTP responses and failures after connection establishment are returned
without retry.

All three C2 connectors support `--dry-run`. They still authenticate to the C2
platform and download files, then log `WOULD UPLOAD` with each file's original
path, project, source, byte count, and SHA-256. They skip Nemesis health checks,
project lookups and uploads (a project named by name is shown by that name). Dry runs use a temporary cache that is removed on exit.

```bash
uv run nemesis connect-mythic --config settings_mythic.yaml --dry-run
uv run nemesis connect-outflank --config settings_outflank.yaml --dry-run
uv run nemesis connect-cobaltstrike --config settings_cobaltstrike.yaml --dry-run
```

### Connector config files

Without `--config`, a connector uses the first `settings_<connector>.yaml` it finds in the current directory,
`$XDG_CONFIG_HOME/nemesis` (`~/.config/nemesis`), then `$XDG_CONFIG_DIRS/nemesis` (`/etc/xdg/nemesis`), the same
places as `nemesis.toml`. If none exists it exits with the paths it searched. `--showconfig` prints the commented
example that ships with the CLI (kept in `nemesis_cli/examples/`), so a config can be started with:

```bash
mkdir -p ~/.config/nemesis
nemesis connect-mythic --showconfig > ~/.config/nemesis/settings_mythic.yaml
```

The Mythic connector stores its discovery cursor and pending file UUIDs in
SQLite, scoped to the Mythic URL and selected operation. It
discovers incomplete file records too, then watches pending files through live
GraphQL subscriptions in batches of up to 100 IDs. Completion and deletion
updates arrive over WebSockets; there is no periodic connector metadata polling.
Hasura evaluates live queries every second by default. Pending subscriptions
receive a fresh snapshot after reconnecting, using the saved queue. Failed
transfers still use retry timers even if no further metadata updates arrive.
Transient failures retry after 5, 10, 20, 40, 80, 160, then 300 seconds. If Nemesis accepted a file but
the connection failed before its response arrived, a retry may submit a
duplicate; delivery is at least once while the remote outcome is uncertain.

### connect-mythic
Synchronize data between Mythic C2 framework and Nemesis.

**Configuration:**
- Reads `settings_mythic.yaml` (see [Connector config files](#connector-config-files)) or `--config`
- `--showconfig`: Print the example configuration
- `--dry-run`: Download files and log upload previews without contacting Nemesis

### connect-outflank
Ingest data from Outflank Stage1 C2 into Nemesis.

**Configuration:**
- Reads `settings_outflank.yaml` (see [Connector config files](#connector-config-files)) or `--config`
- `--showconfig`: Print the example configuration
- `--dry-run`: Download files and log upload previews without contacting Nemesis

### connect-cobaltstrike
Ingest data from Cobalt Strike into Nemesis.

A Cobalt Strike startup or monitor failure exits with status 1 and cancels any
other running monitors.

**Configuration:**
- Reads `settings_cobaltstrike.yaml` (see [Connector config files](#connector-config-files)) or `--config`
- `--showconfig`: Print the example configuration
- `--dry-run`: Download files and log upload previews without contacting Nemesis

### Collector IDs and processing state

Set `agent_id` inside each collector's YAML entry to identify the C2 instance on uploaded files.
When omitted, the defaults are `mythic`, `stage1` (Outflank), and `cobaltstrike`.
Empty or whitespace-only IDs are rejected.

Collectors keep separate SQLite state files under `cache_db_path` (Cobalt Strike and Outflank)
or `db.path` (Mythic). Both default to `$XDG_STATE_HOME/nemesis/connectors`
(`~/.local/state/nemesis/connectors`). `tools/mythic_connect.sh` keeps Mythic state on the
`nemesis-connector-state` Docker volume. Each database is identified by the framework, server URL, project id, and
agent ID, so different instances can run together without sharing download IDs or stream cursors.
Keep those values stable across restarts. Two processes for the same instance cannot
open its database concurrently: the second exits with an "in use by another process" error.
Each connector logs the resolved path of every instance database at startup, and
`connect-* --help` shows the default state location.

Changing an instance's URL, project, or agent ID starts fresh processing state (renaming the project does not).

Each connector names its Nemesis project in its config (Mythic: `project`; Cobalt Strike: `project`; Outflank:
`project`, by default the Nemesis project named like the Outflank project), by name or id. The connector looks a name
up once at start with its token (`GET /api/projects?name=<name>`, case-insensitive) and stops with an error naming
the project when it doesn't exist or the token can't reach it.

### Retries, limits and metadata

Cobalt Strike and Outflank record a download as done only after Nemesis accepts it. Transient
failures (C2 or Nemesis outages, timeouts, a file not yet in Outflank's download directory) retry
after 5, 10, 20, 40, 80, 160, then 300 seconds. C2 404s, files over `nemesis.max_file_size`, and
Nemesis 4xx rejections are recorded as permanent failures and not retried. Outflank downloads are
picked up only once their transfer completes. Downloads whose beacon or implant has left the C2's
list are still uploaded.

Mythic retries transient errors, including Mythic restarts, and stops only on authentication,
permission or schema errors. Downloads that make no progress for `sync.pending_give_up_days`
(default 7) are given up, and at most `sync.max_pending_subscriptions` (default 10) live
subscriptions are open at once; further pending files are polled. A periodic check picks up
files the discovery stream skipped. Screenshots and files without a full path are uploaded
under their file name alone.

### Certificate trust

Certificates are verified against the system trust store unless a CA file (PEM) is given, which then
replaces the system store for that connection:

- `submit` and `monitor`: `--ca-file PATH` or `NEMESIS_CA_FILE`.
- Connectors: `nemesis.ca_file` for Nemesis; `ca_file` on each Cobalt Strike or Outflank entry, or
  `networking.ca_file` for Mythic.
- Docker helpers mount the file for you: `tools/submit.sh --ca-file` / `NEMESIS_CA_FILE`,
  `tools/monitor_folder.sh --ca-file`, and `tools/mythic_connect.sh` with `NEMESIS_CA_FILE` /
  `MYTHIC_CA_FILE`.

`--ignore-cert-errors` (or `validate_https_certs: false`) turns verification off and ignores CA files.

All connectors verify the C2's TLS certificate unless `--ignore-cert-errors` is set, download
without a total timeout (a stalled read fails after 300 seconds), and send the C2's collection time as
the upload timestamp. Uploads carry no deletion date: how long data is kept is set on the project in
Nemesis.

### monitor

The folder monitor uploads a file once its size and modification time have not changed for about
two seconds (or, on Linux, as soon as the writer closes it). Every file is uploaded regardless of
its name, including temporary, partial, lock and macOS metadata files; a file renamed into place is
uploaded under its new name. This works the same on Linux and macOS.

## Platforms

Linux and macOS are supported; CI runs the tests on both (`.github/workflows/cli-tests.yml`).
- Config and state live in the XDG directories on both (`~/.config/nemesis`, `~/.local/state/nemesis`; not
  `~/Library`), honoring `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS` and `XDG_STATE_HOME`.
- The CLI needs no OpenSSL or GNU tools: its TLS certificate is made with the `cryptography` library.
- On macOS, `start` sizes file-enrichment replicas to Docker Desktop's VM (`docker info`), not the Mac's CPUs.
- The dev compose files use host networking, which on macOS needs a recent Docker Desktop with host networking
  enabled; prod doesn't depend on it.

## Additional Tools

These are development tools, run from this directory rather than installed as commands:

- **stress_test**: Load testing tool for API performance evaluation (`uv run python -m nemesis_cli.stress_test`)
- **module_runner**: Standalone execution of file enrichment modules for development and testing
  (`uv run python -m nemesis_cli.module_runner`)

## Authentication

`submit`, `monitor` and the connectors authenticate to Nemesis with an API token (`nem_...`), sent as a bearer token.
Create one in the web interface under **Settings > API tokens**; for an unattended connector, create a service account
under **Settings > Accounts**, assign it to the project and create a token for it that is limited to that project.

- `submit` and `monitor` take it with `-t/--token` or from `NEMESIS_API_TOKEN`.
- Or sign in through the browser instead: `nemesis login -h HOST` keeps an access token and a refresh token for that
  host, renewed as they run out, which `submit` and `monitor` use when no token is given. `nemesis logout -h HOST`
  ends it. See [the CLI docs](../../docs/cli.md#authentication).
- Connectors take it from `nemesis.credential.token` in their YAML file (or `NEMESIS_<CONNECTOR>__NEMESIS__CREDENTIAL__TOKEN`).

A token acts as its owner: uploads are accepted only for projects that exist and that the owner (and the token) can reach.

# Manually running with Python
1. Navigate to the cli directory. Perform all the following steps from this directory.
```bash
cd Nemesis/projects/cli
```

2. Install dependencies and run it:
```bash
uv sync
uv run python -m nemesis_cli
```

# Manually Building and Using with Docker
1. Navigate to the cli directory. Perform all the following steps from this directory.
```bash
cd Nemesis/projects/cli
```

2. Build the base images:
```bash
docker compose -f ../../compose.base.yaml build
```

3. Build the nemesis-cli image:
```bash
docker build -t nemesis-cli --target prod --no-cache -f Dockerfile ../..
```
Validate `--target` arguments are `prod` or `dev`.


4. Run the nemesis-cli container:
```bash
docker run --network host -v /:/data --rm nemesis-cli submit /data/etc/issue
```

# Using Docker Compose
## Pull the published production image and run it
1. Navigate to the cli directory. Perform all the following steps from this directory.
```bash
cd Nemesis/projects/cli
```

2. Pull the published production container and run it:
```bash
docker compose -f compose.yaml run --rm cli
```

## Build and run the dev/production images
1. Navigate to the cli directory. Perform all the following steps from this directory.
```bash
cd Nemesis/projects/cli
```

2. Build the base images:
```bash
docker compose -f ../../compose.base.yaml build
```

3. Build and run the dev or production containers.

To run the development container, run the following. This mounts CLI's code into container and uses the dev base image. It implicitly merges compose.yaml and compose.override.yaml.
```bash
docker compose run --rm cli
```

Alternatively, you can build the production image and run it with the following:
```bash
docker compose -f compose.yaml -f compose.prod.build.yaml run --rm cli
```


# Using submit.sh (in dev)
## Building the dev image
1. Navigate to the cli directory. Perform all the following steps from this directory.
```bash
cd Nemesis/projects/cli
```

2. Build the base images:
```bash
docker compose -f ../../compose.base.yaml build
```

3. Build the nemesis-cli image:
```bash
docker build -t nemesis-cli --target dev --no-cache -f Dockerfile ../..
```

4. Export NEMESIS_CLI_IMAGE
```bash
export NEMESIS_CLI_IMAGE=nemesis-cli:latest
```

5. Run ./submit.sh as normal:
```bash
cd ../..
./tools/submit.sh --help
```
