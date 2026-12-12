# Nemesis CLI

The Nemesis CLI provides tools for interacting with the Nemesis platform, including file submission and data synchronization with external C2 frameworks.

## Overview

The CLI supports four main operations:

- **File Submission**: Upload files directly to Nemesis for processing
- **Folder Monitoring**: Monitor a folder for new files and submit them to Nemesis for processing
- **Mythic Connector**: Synchronize data between Mythic C2 and Nemesis
- **Outflank Connector**: Ingest data from Outflank Stage1 C2 into Nemesis

## Installation & Setup
You can run the Nemesis CLI via its published docker image or by building/running the Python project locally. In general, the easiest way to use it is with the docker helper scripts found in the `./tools/` folder that are detailed below.

### Docker Method (Recommended)

You can pull and run the latest version of the Nemesis CLI docker image with the following command:
```bash
docker run ghcr.io/specterops/nemesis/cli
```
You can then manually invoke it using `docker run`. For example, the following mounts a folder into the container and submits a file:
```bash
docker run --rm --network host -e NEMESIS_API_TOKEN -v /tmp/:/data ghcr.io/specterops/nemesis/cli submit /data -r --project my-project
```

The helper scripts `./tools/submit.sh`, `./tools/monitor_folder.sh`, and `./tools/mythic_connect.sh` wrap the required docker syntax for ease of use and are highly recommended.

If you want to manually build the docker images, see [the Nemesis CLI project's README](https://github.com/SpecterOps/Nemesis/blob/main/projects/cli/README.md).

### pip / pipx

The CLI is also a Python package (`specterops-nemesis`, Python 3.13+) that installs a `nemesis` command:

```bash
pipx install "git+https://github.com/SpecterOps/Nemesis#subdirectory=projects/cli"   # or: uv tool install ...
```

Installed this way it can also deploy Nemesis without a checkout of the repo: `nemesis init` writes the compose file
and its configuration to `~/.local/share/nemesis`, and `nemesis start prod` then runs the images released with that CLI
version. See [the CLI README](https://github.com/SpecterOps/Nemesis/blob/main/projects/cli/README.md#deploying-without-a-checkout).

### Local Method (Development)
To use the Nemesis CLI locally or for development, install at least Python 3.13 and [install uv](https://docs.astral.sh/uv/getting-started/installation/). Then, run the following:

```bash
cd Nemesis/projects/cli
uv sync
uv run python -m nemesis_cli <command>
```

## Timestamps

Times sent to Nemesis (file `timestamp` metadata and container metadata) must be ISO 8601 datetimes with a
timezone, for example `2026-01-01T12:00:00Z` or `2026-01-01T14:00:00+02:00`. Times without a timezone are rejected;
Nemesis stores everything in UTC. The CLI and connectors already send timezone-aware times.

Uploads carry no deletion date. How long data is kept is set on the project in Nemesis (its end date and retention
periods), and a project that has ended takes no new data.

## HTTPS Certificate Verification

The CLI and all connectors verify HTTPS certificates by default, against the system trust store. Nemesis creates a
self-signed certificate for each deployment on its first start (`infra/traefik/certs/server.crt`). The safest way to use it is to trust that certificate
explicitly with a CA file (below). Otherwise you must either install a trusted certificate or opt out of verification
using either:

- the `-k`/`--ignore-cert-errors` flag (available on `submit`, `monitor`, `connect-mythic`, `connect-outflank`, and
  `connect-cobaltstrike`), or
- the `NEMESIS_IGNORE_CERT_ERRORS=1` environment variable. The `./tools/*.sh` helper scripts forward this variable into
  the container.

```bash
./tools/submit.sh /path/to/file --ignore-cert-errors

# or
export NEMESIS_IGNORE_CERT_ERRORS=1
./tools/submit.sh /path/to/file
```

For connectors, `--ignore-cert-errors` overrides the config file's `validate_https_certs` setting, which applies to both
the Nemesis and C2 connections. Any connector setting can also be set with an environment variable, which wins over
the config file: `NEMESIS_MYTHIC__`, `NEMESIS_OUTFLANK__` or `NEMESIS_COBALTSTRIKE__` followed by the setting's keys
joined by `__` (e.g. `NEMESIS_MYTHIC__NETWORKING__VALIDATE_HTTPS_CERTS=false`, `NEMESIS_OUTFLANK__CONN_TIMEOUT_SEC=60`).

**Disabling verification is insecure:** anyone positioned on the network path can intercept the API token
and every uploaded file. Prefer a CA file or a trusted certificate on Nemesis.

If Nemesis's certificate isn't trusted, a command stops before uploading anything with one error that says so and
names both fixes.

### Trusting a specific CA or self-signed certificate

Every command can verify against a PEM file of CAs instead of the system trust store. The file replaces the system
store for that connection, so you can pin Nemesis's (or a C2 server's) own self-signed certificate. When verification is
turned off (`--ignore-cert-errors` or `validate_https_certs: false`), the CA file is ignored.

| Command | Nemesis connection | C2 connection |
|---------|--------------------|---------------|
| `submit`, `monitor` | `--ca-file PATH` or `NEMESIS_CA_FILE=PATH` | — |
| `connect-cobaltstrike`, `connect-outflank` | `nemesis.ca_file` in the config | `ca_file` on each `cobaltstrike`/`outflank` entry |
| `connect-mythic` | `nemesis.ca_file` in the config | `networking.ca_file` in the config |

```bash
uv run python -m nemesis_cli submit /path/to/file --project my-project --ca-file infra/traefik/certs/server.crt

# Docker helpers mount the file into the container for you
NEMESIS_CA_FILE=infra/traefik/certs/server.crt ./tools/submit.sh /path/to/file
./tools/monitor_folder.sh /path/to/folder --ca-file infra/traefik/certs/server.crt
NEMESIS_CA_FILE=nemesis.crt MYTHIC_CA_FILE=mythic.crt ./tools/mythic_connect.sh settings_mythic.yaml
```

Config paths may use `~`; a missing file is rejected when the command starts. When running a connector with
`docker run`, mount the CA file into the container and point the config at its container path. `mythic_connect.sh`
does this for you through `NEMESIS_CA_FILE` and `MYTHIC_CA_FILE`, which override `nemesis.ca_file` and
`networking.ca_file`.

## Authentication

`submit` and `monitor` act as you, either through a browser sign-in (`nemesis login`) or with an **API token**
(`nem_...`). The connectors use API tokens. Either way the CLI acts with your current role (see
[authentication](authentication.md)).

- **Sign in through the browser** (`submit`, `monitor` on your own machine):

  ```bash
  nemesis login -h nemesis.example.com:7443
  nemesis submit -h nemesis.example.com:7443 --project my-project /path/to/file
  ```

  `nemesis login` opens Nemesis in the browser, where you sign in (password or single sign-on) and allow the CLI. It
  then keeps an access token (an hour) and a refresh token for that host in `$XDG_CONFIG_HOME/nemesis/credentials.json`
  (default `~/.config/nemesis/`, readable by you alone), and renews them as they run out, so a long `monitor` keeps
  working. `submit` and `monitor` use them when no token is given. The sign-in reaches all of your projects; unused
  for 30 days it ends, and changing your password ends it too. **Settings > API tokens** lists it under "CLI sign-ins",
  where you can end it; `nemesis logout -h HOST` ends it from the terminal. Without a display (over SSH), or with
  `--no-browser`, it prints the address to open in any browser, and the page there shows a code to paste back. It
  first checks the sign-in already kept for the host: while Nemesis still accepts it, `nemesis login` says so and
  keeps it (`--force` signs in again and ends the old one).

  Run at a terminal without a token, `submit` and `monitor` check the kept sign-in before they start; when there is
  none, or Nemesis ended it, they offer to sign in right there (the same browser sign-in) and then carry on. In a
  script, a container or a pipe they don't ask: they stop and say to run `nemesis login`.
- **With an API token** (scripts, containers, or a token limited to some projects): in the web interface open
  **Settings > API tokens** and create a token. Pass it with `-t/--token`, or better, set `NEMESIS_API_TOKEN` so it
  stays off the command line and out of shell history; it is used instead of a sign-in. `./tools/submit.sh` and
  `./tools/monitor_folder.sh` pass `NEMESIS_API_TOKEN` on to the container (they don't see the sign-in, which is kept
  on the host).
- **For an unattended connector** (Mythic, Cobalt Strike, Outflank, Velociraptor): under **Settings > Accounts** create a
  service account, add it to the connector's project (**Settings > Projects**), and create a token for it. Limit the
  token to that project, so a leaked token reaches nothing else. Put it in the connector's config as
  `nemesis.credential.token`.

The project given with `--project` (or in a connector's config) is a project name or id, and must already exist in
Nemesis and the token must reach it. A name is looked up once (`GET /api/projects?name=<name>`, case-insensitive) with
the same credentials, and uploads name the project by its id. `submit` and `monitor` check this once before uploading anything (a token limited to some projects sees
only those) and stop with one message if the project is missing, out of reach or has ended; if Nemesis still refuses an
upload partway through, the run stops there and reports the server's reason. A token is shown once when it is
created; revoke it on the same page.

```bash
export NEMESIS_API_TOKEN='nem_...'
./tools/submit.sh /path/to/file --project my-project
```

## File Submission

Submit files to Nemesis for processing and enrichment.

The `./tools/submit.sh` script wraps the docker syntax automatically.

### Basic Usage

**./tools/submit.sh (easiest option, preferred) :**
```bash
# Submit a single file (NEMESIS_API_TOKEN holds the API token; the project must exist)
./tools/submit.sh /path/to/file --project my-project

# Submit multiple files
./tools/submit.sh /path/to/file1 /path/to/file2 --project my-project

# Submit directory
./tools/submit.sh /path/to/directory/ --project my-project

# Submit directory recursively (-r or --recursive)
./tools/submit.sh -r /path/to/directory/ --project my-project

# Submit directory, changing the Nemesis server (default is localhost) and passing the API token on the
# command line instead of in NEMESIS_API_TOKEN
./tools/submit.sh /path/to/directory/ \
  --project my-project \
  --host nemesis.example.com:7443 \
  --token nem_...

# Submit files customizing various options and use debug logging
./tools/submit.sh submit /path/file1 /path/file2  \
  --host nemesis.example.com:7443 \
  --project my-project \
  --source host://HOST1 \
  --agent-id my-agent \
  --workers 5 \
  --recursive \
  --debug
```

**Local (uv) :**
```bash
# Submit a single file w/ local env
cd Nemesis/projects/cli
uv run python -m nemesis_cli submit /data/file --project my-project
```

### Options Reference

**See all ./tools/submit.sh options:**
```bash
% ./tools/submit.sh --help
Usage: python -m nemesis_cli submit [OPTIONS] [PATHS]...

  Submit files to Nemesis for processing: PATHS (files or directories), or one
  file with -f

Options:
  --debug                Enable debug logging
  -h, --host TEXT        Host and port in format HOST:PORT  [default:
                         0.0.0.0:7443]
  -r, --recursive        Recursively process subdirectories
  -w, --workers INTEGER  Number of worker threads  [default: 10]
  -t, --token TEXT       Nemesis API token (nem_...): create one in the web
                         interface under Settings > API tokens  [env var:
                         NEMESIS_API_TOKEN; required]
  -j, --project TEXT     Project to submit to, by name or id: it must exist
                         and the token must reach it  [required]
  -s, --source TEXT      Source name for metadata (e.g., 'host://HOST1')
  -a, --agent-id TEXT    Agent ID for metadata  [default:
                         submitunknown_user@docker-desktop]
  -f, --file FILE        Path to a single file to submit, instead of PATHS
  --help                 Show this message and exit.
```

| Option        | Default               | Description                                                             |
| ------------- | --------------------- | ----------------------------------------------------------------------- |
| `--host`      | `0.0.0.0:7443`        | Nemesis host and port                                                   |
| `--recursive` | `false`               | Process subdirectories                                                  |
| `--workers`   | `10`                  | Number of upload threads                                                |
| `--token`     | `$NEMESIS_API_TOKEN`  | Nemesis API token (required)                                            |
| `--project`   | (required)            | Project to submit to, by name or id: it must exist and the token must reach it |
| `--source`    | `unknown://unknown`   | Source name (e.g., 'host://HOST1' or 'https://domain.com') for metadata; see note below |
| `--agent-id`  | `submit<user>@<host>` | Agent ID for metadata                                                   |
| `--debug`     | `false`               | Enable debug logging                                                    |
| `-k`, `--ignore-cert-errors` | `false`      | Skip HTTPS certificate verification (env: `NEMESIS_IGNORE_CERT_ERRORS`) |
| `--ca-file`            | system store | PEM file of CAs to trust for Nemesis (env: `NEMESIS_CA_FILE`) |

**Source:** every file Nemesis stores has a source. When `--source` is omitted the CLI logs a warning and Nemesis records
`unknown://unknown`. Files with that source are never correlated with each other — registry hive pairing, Chromium key
lookups and decryption linking, file listings and linkings all skip them — because they may come from different
machines. Pass the real origin (e.g. `--source host://WS01`) whenever you know it.

### Original file times and ownership

For each file (not for `--container` uploads), `submit` and `monitor` also send the file's times and ownership on
the machine running the CLI: `modification_time` and `access_time`, `creation_time` where the platform records it
(macOS, Windows, some Linux filesystems), and `security_info` (owner, group and mode bits; Windows sends only the
mode). These are optional `/api/files` metadata fields; any client can send them as timezone-aware ISO 8601 times.
Files extracted from containers get the same fields from the archive or disk image: ZIP modification times (read as
UTC, because ZIP stores no timezone), tar and 7z modification times, tar owner/group/mode, and disk-image
created/modified/accessed times with UID/GID/mode. The file details page shows them under Submission Metadata.

## Folder Monitoring

Monitor a folder for new files and automatically submit them to Nemesis for processing. This includes both existing files (optional) and any new files added to the folder while monitoring is active.

The `./tools/monitor_folder.sh` script wraps the docker syntax automatically.

### Basic Usage

**./tools/monitor_folder.sh (easiest option, preferred) :**
```bash
# Monitor a directory for new files (NEMESIS_API_TOKEN holds the API token; the project must exist)
./tools/monitor_folder.sh /path/to/directory --project my-project

# Monitor only for new files (skip existing files)
./tools/monitor_folder.sh /path/to/directory --project my-project --only-monitor

# Monitor a directory upload files to a Nemesis server
./tools/monitor_folder.sh /path/to/directory \
  --project my-project \
  --host nemesis.example.com:7443
```

**docker:**
```bash
# Monitor a directory (-e NEMESIS_API_TOKEN passes the API token from your shell)
docker run \
  --rm -ti \
  --network host \
  -e NEMESIS_API_TOKEN \
  -v /path/to/directory:/data/directory \
  ghcr.io/specterops/nemesis/cli \
  monitor /data/directory --project my-project

# Monitor only for new files (skip existing)
docker run \
  --rm -ti \
  --network host \
  -e NEMESIS_API_TOKEN \
  -v /path/to/directory:/data/directory \
  ghcr.io/specterops/nemesis/cli \
  monitor /data/directory --project my-project --only-monitor

# Monitor a directory with advanced configuration
docker run \
  --rm -ti \
  --network host \
  -e NEMESIS_API_TOKEN \
  -v /path/to/directory:/data/directory \
  ghcr.io/specterops/nemesis/cli \
  monitor /data/directory \
  --host nemesis.example.com:7443 \
  --project my-project \
  --source host://HOST1 \
  --agent-id my-agent \
  --workers 5  \
  --debug
```

**Local (uv) :**
```bash
# Monitor a directory w/ local env
cd Nemesis/projects/cli
uv sync
uv run python -m nemesis_cli monitor /path/to/directory
```

### Options Reference

| Option           | Default                | Description                                                             |
| ---------------- | ---------------------- | ----------------------------------------------------------------------- |
| `--host`         | `0.0.0.0:7443`         | Nemesis host and port                                                   |
| `--token`        | `$NEMESIS_API_TOKEN`   | Nemesis API token (required)                                            |
| `--project`      | (required)             | Project to submit to, by name or id: it must exist and the token must reach it |
| `--source`       | `unknown://unknown`    | Source name (e.g., 'host://HOST1' or 'https://domain.com') for metadata; see note below |
| `--agent-id`     | `monitor<user>@<host>` | Agent ID for metadata                                                   |
| `--workers`      | `10`                   | Number of upload threads for initial submission                         |
| `--only-monitor` | `false`                | Skip existing files, only monitor for new ones                          |
| `--debug`        | `false`                | Enable debug logging                                                    |
| `-k`, `--ignore-cert-errors` | `false`          | Skip HTTPS certificate verification (env: `NEMESIS_IGNORE_CERT_ERRORS`) |
| `--ca-file`            | system store     | PEM file of CAs to trust for Nemesis (env: `NEMESIS_CA_FILE`) |


## Mythic Connector

Synchronize data between Mythic C2 and Nemesis, including callbacks, tasks, and file downloads.

The `./tools/mythic_connect.sh` script wraps the docker syntax automatically.

### Configuration

Create a configuration file (e.g., `settings_mythic.yaml`; `nemesis connect-mythic --showconfig` prints a commented
example). Without `--config`, the connector looks for `settings_mythic.yaml` in the current directory, then
`~/.config/nemesis/` and `/etc/xdg/nemesis/`:

```yaml
project: "ASSESS-TEST"  # Nemesis project to upload to, by name or id; a name is looked up once at start

mythic:
  url: "https://mythic.local:7443"
  agent_id: "mythic"  # Identifies this Mythic instance on uploaded files

  # Password authentication
  credential:
    username: "mythic_user"
    password: "mythic_password"

  # OR Token authentication
  # credential:
  #   token: "mythic_api_token"

nemesis:
  url: "https://nemesis.local:7443/"
  credential:
    # A Nemesis API token (see "Authentication" above); limit it to this connector's project
    token: "nem_..."
  max_file_size: 1000000000  # 1GB limit
  # ca_file: "~/nemesis-ca.pem"  # Optional: trust only these CAs for Nemesis (default: system trust store)

# Optional: connector state directory (default: $XDG_STATE_HOME/nemesis/connectors
# or ~/.local/state/nemesis/connectors)
# db:
#   path: "~/.local/state/nemesis/connectors"

networking:
  timeout_sec: 30
  validate_https_certs: true  # Verifies Mythic's certificate for logins, GraphQL, websockets and downloads
  # ca_file: "/path/to/mythic-ca.pem"  # Optional: trust only these CAs for Mythic (default: system trust store)

sync:
  pending_give_up_days: 7  # Stop waiting for a download with no new chunks for this many days
  max_pending_subscriptions: 10  # Websockets watching unfinished downloads (100 each); the rest are polled every 30 s
```

The connector keeps its discovery cursor and which files it has uploaded in a SQLite file under
`db.path`. It logs the exact path at startup. Keep this directory between runs, or every Mythic file is
uploaded again (see [Connector state in Docker](#connector-state-in-docker)).

It syncs agent downloads and screenshots from every operation the Mythic user belongs to. Screenshots and
downloads that Mythic stores without a full remote path are uploaded under their file name alone.
Collection time comes from Mythic.
Mythic restarts and proxy errors are retried with backoff; rejected credentials or permissions stop the
connector.

### Usage

**./tools/mythic_connect.sh (easiest option, preferred) :**
```bash
./tools/mythic_connect.sh /path/to/settings_mythic.yaml
```

The script keeps connector state in the `nemesis-connector-state` Docker volume (set
`NEMESIS_CONNECTOR_STATE_VOLUME` to use another), overriding any `db.path` in the config file.

**docker :**
```bash
# Run with mounted config file
docker run \
  --rm -ti \
  -v nemesis-connector-state:/root/.local/state \
  -v /path/to/settings_mythic.yaml:/config/settings_mythic.yaml \
  ghcr.io/specterops/nemesis/cli \
  connect-mythic -c /config/settings_mythic.yaml

# Show example configuration
docker run --rm ghcr.io/specterops/nemesis/cli connect-mythic --showconfig

# Enable debug logging
docker run --rm -ti \
  -v nemesis-connector-state:/root/.local/state \
  -v /path/to/settings_mythic.yaml:/config/settings_mythic.yaml \
  ghcr.io/specterops/nemesis/cli \
  connect-mythic -c /config/settings_mythic.yaml --debug
```

### What Gets Synchronized

- **File Downloads**: Agent-collected files
- **Screenshots**: Visual captures from agents

## Cobalt Strike Connector

Ingest data from Cobalt Strike into Nemesis.

### Requirements

- The Cobalt Strike API Server should be running. For information on starting the REST API server, see [Starting the REST API Server](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-rest-server.htm).
- Cobalt Strike should be installed and configured.
- Cobalt Strike should be properly licensed

### Configuration

Create a configuration file (e.g., `settings_cobaltstrike.yaml`; `--showconfig` prints an example, and without
`--config` the same places as for Mythic are searched):

```yaml
cache_db_path: "~/.local/state/nemesis/connectors"
conn_timeout_sec: 5
validate_https_certs: true

nemesis:
  url: "https://nemesis.example.com"
  credential:
    # A Nemesis API token (see "Authentication" above); limit it to this connector's project
    token: "nem_..."
  max_file_size: 1000000000
  # ca_file: "~/nemesis-ca.pem"  # Optional: trust only these CAs for Nemesis (default: system trust store)

cobaltstrike:
  - url: "https://cobaltstrike.example.com:50443"
    credential:
      username: "nemesis_bot"
      password: "cobaltstrike_password"

    project: "my-assessment"  # Nemesis project, by name or id; a name is looked up once at start
    agent_id: "cobaltstrike"  # Identifies this Cobalt Strike instance on uploaded files
    poll_interval_sec: 3
    # ca_file: "~/cobaltstrike-ca.pem"  # Optional: trust only these CAs for this server
```

### Usage

```bash
# Run with mounted config file
docker run \
  --rm -ti \
  -v nemesis-connector-state:/root/.local/state \
  -v /path/to/settings_cobaltstrike.yaml:/config/settings_cobaltstrike.yaml \
  ghcr.io/specterops/nemesis/cli \
  connect-cobaltstrike -c /config/settings_cobaltstrike.yaml

# Show example configuration
docker run --rm ghcr.io/specterops/nemesis/cli connect-cobaltstrike --showconfig

# Enable debug logging
docker run --rm \
  -v nemesis-connector-state:/root/.local/state \
  -v /path/to/settings_cobaltstrike.yaml:/config/settings_cobaltstrike.yaml \
  ghcr.io/specterops/nemesis/cli \
  connect-cobaltstrike -c /config/settings_cobaltstrike.yaml --debug
```

## Outflank Connector

Ingest data from Outflank Stage1 C2 into Nemesis.

### Configuration

Create a configuration file (e.g., `settings_outflank.yaml`; `--showconfig` prints an example, and without
`--config` the same places as for Mythic are searched):

```yaml
cache_db_path: "~/.local/state/nemesis/connectors"
conn_timeout_sec: 5
validate_https_certs: true

nemesis:
  url: "https://nemesis.example.com"
  credential:
    # A Nemesis API token (see "Authentication" above); limit it to this connector's project
    token: "nem_..."
  max_file_size: 1000000000
  # ca_file: "~/nemesis-ca.pem"  # Optional: trust only these CAs for Nemesis (default: system trust store)

outflank:
  - url: "https://stage1.example.com"
    credential:
      username: "nemesis_bot"
      password: "outflank_password"
    agent_id: "stage1"  # Identifies this Outflank instance on uploaded files
    # project: "my-assessment"  # Optional: Nemesis project, by name or id (default: the one named like the Outflank project)
    # ca_file: "~/stage1-ca.pem"  # Optional: trust only these CAs for this server

    # Optional: Read from disk instead of API
    # downloads_dir_path: "/opt/stage1/shared/downloads"
```

### Usage

```bash
# Run with mounted config file
docker run \
  --rm -ti \
  -v nemesis-connector-state:/root/.local/state \
  -v /path/to/settings_outflank.yaml:/config/settings_outflank.yaml \
  ghcr.io/specterops/nemesis/cli \
  connect-outflank -c /config/settings_outflank.yaml

# Show example configuration
docker run --rm ghcr.io/specterops/nemesis/cli connect-outflank --showconfig

# Enable debug logging
docker run --rm \
  -v nemesis-connector-state:/root/.local/state \
  -v /path/to/settings_outflank.yaml:/config/settings_outflank.yaml \
  ghcr.io/specterops/nemesis/cli \
  connect-outflank -c /config/settings_outflank.yaml --debug
```

## Connector state in Docker

The Mythic, Cobalt Strike and Outflank connectors record which downloads they have already uploaded. By
default this lives in `~/.local/state/nemesis/connectors` (or `$XDG_STATE_HOME/nemesis/connectors`), set by
`db.path` for Mythic and `cache_db_path` for the others. Each connector logs the exact path at startup, and
`connect-* --help` shows the default.

A `docker run --rm` container loses that directory when it exits, so the examples above mount the named
volume `nemesis-connector-state` at `/root/.local/state`. Without it, every restart uploads every file again.
If you set `db.path` or `cache_db_path` in the config file, point it inside the mounted volume. Dry runs
(`--dry-run`) use a temporary directory and don't need the volume.

## Common Docker Patterns

### Volume Mounting

```bash
# Mount single file
-v /host/path/file.txt:/container/path/file.txt

# Mount directory
-v /host/path/directory:/container/path/directory

# Mount config file
-v /host/path/config.yaml:/config/config.yaml
```

### Network Access

Use `--network host` if the CLI needs to access services on the host network:

```bash
docker run --rm --network host \
  -v /path/to/config.yaml:/config/config.yaml \
  ghcr.io/specterops/nemesis/cli \
  connect-mythic -c /config/config.yaml
```

### Environment Variables

Pass environment variables for dynamic configuration:

```bash
docker run --rm \
  -e NEMESIS_HOST=nemesis.example.com \
  -e NEMESIS_API_TOKEN \
  ghcr.io/specterops/nemesis/cli \
  submit /data/file --host $NEMESIS_HOST --project my-project
```

## Troubleshooting

### Common Issues

1. **Connection refused**: Check that Nemesis/Mythic/Outflank services are running and accessible
2. **Permission denied**: Ensure Docker has permission to access mounted files/directories
3. **SSL certificate errors**: For self-signed certificates, trust the certificate with `--ca-file`/`NEMESIS_CA_FILE` (or `ca_file` in connector configs), or as a last resort pass `--ignore-cert-errors` or set `NEMESIS_IGNORE_CERT_ERRORS=1`. See [HTTPS Certificate Verification](#https-certificate-verification)
4. **Large file uploads**: Adjust `max_file_size` and `--workers` for better performance

### Debug Mode

Enable debug logging for detailed information:

```bash
# For connectors
cli connect-mythic -c config.yaml --debug

# For file submission
cli submit /data/files --debug
```

## Performance Tuning

### File Submission

- Increase `--workers` for parallel uploads (default: 10)
- Use `--recursive` efficiently by targeting specific directories
- Monitor network bandwidth and adjust workers accordingly

### Connectors

- Adjust `timeout_sec` based on network conditions
- Use `downloads_dir_path` for better performance with Outflank
