# Quickstart Guide

Here's a quickstart guide to setting up the Nemesis platform.

### Prerequisites

Ensure your machine meets the following requirements:

- **OS**: Linux (use Debian 12) or macOS
- **Processors**: 4 cores
- **Memory**: 12+ GB RAM
- **Disk Space**: 100 GB
- **Architecture**: x64 or Arm

- **Docker/Docker-Compose:**
  - Docker version 28.0.0 or higher is recommended. See [Docker's installation instructions](https://docs.docker.com/engine/install/) for instructions on installing Docker. Running the Docker Engine on Linux or on OS X via Docker Desktop is recommended. If using Docker Desktop, ensure that the VM is configured with sufficient RAM/Disk/swap.


**NOTE:** for OCR in languages other than English, set the `TIKA_OCR_LANGUAGES` ENV var before launching with the [Tesseract language codes](https://github.com/tesseract-ocr/tessdata_fast) (no rebuild needed; see [Enrichment Configuration](enrichment_configuration.md)):
```bash
$ export TIKA_OCR_LANGUAGES="eng chi_sim chi_tra jpn rus deu spa"
```


### Step 1: Clone the Nemesis Repository
```bash
git clone https://github.com/SpecterOps/Nemesis
cd Nemesis
```

### Step 2: Configuration
Create a `.env` file using the provided [env.example](https://github.com/SpecterOps/Nemesis/blob/main/env.example) as a template:
```bash
cp env.example .env
```
Then review the values in the `.env` file with a text editor.

(With the [`nemesis` CLI](cli.md) you never edit `.env`: `nemesis init` writes a `nemesis.toml` listing the same settings, with the same defaults, and keeps only the generated secrets in `.env`; `nemesis config show --secrets` prints them.)

`.env` holds every setting Nemesis uses, each explained in the file. There are no hidden defaults: every setting in it must be set (the start script refuses to start without one, naming it), and its value is the one Nemesis uses. The first administrator account is the user in `NEMESIS_USER` (`nemesis`) with the password in `NEMESIS_PASSWORD`; see [Users, Roles and Access](authentication.md) for adding users, roles, projects and single sign-on.

There are no default passwords either: the passwords and secrets in `env.example` (PostgreSQL, RabbitMQ, SeaweedFS, Hasura, the Nemesis login, the Dapr API token, ...) are `<32_CHAR_RANDOM_STRING>` placeholders, which `./tools/nemesis-ctl.sh` replaces with random values on the first start and saves in `.env` (at a later start it appends any secret an older `.env` lacks, without touching the other lines). Read them back from `.env` when you need one (e.g. `NEMESIS_PASSWORD` to log in, `RABBITMQ_PASSWORD` for the RabbitMQ UI).

Some Nemesis enrichments allow for (or require) configuration. See the [enrichment configuration](./enrichment_configuration.md) guide for details, for example to enable PII detection (which can be a performance hit).

**NOTE:** Nemesis keeps files in its bundled SeaweedFS by default. To use an external S3-compatible store instead (AWS S3, MinIO, Ceph, R2, ...), set `STORAGE_BACKEND="s3"`, its `S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET` (which must already exist) and its keys (`S3_ACCESS_KEY`, `S3_SECRET_KEY`) in `.env`, on a fresh deployment. See the "Object storage" section of `env.example`. The store must support SSE-C (keys supplied by the client: Nemesis encrypts each project's files with its own key); AWS S3 accepts them only over HTTPS.

**NOTE:** `NEMESIS_URL` is used to construct the appropriate absolute hyperlinks for findings and Apprise alerts. It does not affect the hosting of Nemesis itself. If using a hostname, a FQDN is preferred.

**NOTE:** for `APPRISE_URLs` to route user feedback to a specific channel use `?tag=feedback` as shown in the example .env file. Otherwise stock alerts will go to the first URL listed. See the [Alerting](./usage_guide.md#alerting) section of the Usage Guide for more information.

**NOTE:** Nemesis reaches the internet only through its [egress proxy](network.md#the-egress-proxy), which allows nothing for alerts or LLM providers by default. When you set `APPRISE_URLS`, add each notification service's host to `EGRESS_PROXY_ALERTING_ALLOW` (e.g. `hooks.slack.com`); with `--llm`, add your model provider's host to `EGRESS_PROXY_LLM_ALLOW` (the default Bedrock model needs `bedrock-runtime.us-east-1.amazonaws.com`). See [what to update when you change something that reaches the internet](network.md#when-you-change-something-that-reaches-the-internet).

**NOTE:** On the first start, `nemesis-ctl.sh` creates a self-signed TLS certificate for this deployment in `./infra/traefik/certs/` (no certificate ships with Nemesis). To use your own, put it there as `server.crt` and `server.key` before launching Nemesis; it is never replaced.

### Step 3: Start Nemesis
To start Nemesis's core services, run the `./tools/nemesis-ctl.sh` script:

```bash
./tools/nemesis-ctl.sh start prod
```

If you'd like to install the monitoring services and/or LLM agents use the associated optional command line arguments:

```bash
./tools/nemesis-ctl.sh start prod --monitoring [--llm]
```

To keep the settings in another file than `.env`, pass `--env-file PATH` (anywhere on the command line) to `start`, `stop` and `clean`, or set `NEMESIS_ENV_FILE=PATH`; the flag wins. A relative path is taken from the current directory, and the script uses that file in place of `.env` throughout (generated secrets are saved there, and `docker compose` gets it as `--env-file`).

`nemesis-ctl.sh` effectively is a wrapper for `docker compose` commands and is in charge of pulling and starting the appropriate published Nemesis docker images. In general, we recommend people use `nemesis-ctl.sh` instead of manually invoking `docker compose`. For more complex deployment scenarios, see Nemesis's [Docker Compose documentation](docker_compose.md) to understand what `nemesis-ctl.sh` does underneath.

### Step 4: Access the Web Dashboard

In a web browser, open `https://localhost:7443/` (or the URL Nemesis is hosted on) and sign in on the Nemesis sign-in page as the first administrator: the user in `NEMESIS_USER` (`nemesis`) with the `NEMESIS_PASSWORD` from your `.env` file, which `nemesis-ctl.sh` generates on the first start.

Data belongs to a project, and a project must exist before files are sent to it. Open **Access** on the lower left, create a project under **Projects**, and add the other users under **Accounts** (see [Users, Roles and Access](authentication.md)). The project you are working in is picked from a list on the **Settings** page and when uploading.

You will then be shown the main Nemesis dashboard with processed file statistics and enrichment workflow information:

![dashboard](images/nemesis-dashboard.png)

### Step 5: Upload File for Analysis

To manually upload files into Nemesis, click on the "File Upload" link in the sidebar. On this page you can upload one or more files into Nemesis:

![file analysis](images/nemesis-dashboard-file-upload_success.png)

After uploading the files, click on the "Files" link in the sidebar. Once Nemesis processes the files, they will appear in the table:

![file listing](images/nemesis-dashboard-files.png)

Click on the table row to view the file's details:
![Nemesis File Details](images/nemesis-dashboard-file-details.png)

See [Data Ingestion](./usage_guide.md#data-ingestion) for additional ways to ingest data into Nemesis besides manually uploading files through the web interface.

### Step 6: View Other Nemesis Services

Click on the "Help" button on the bottom left to view the additionally exposed Nemesis services. Each route listed is a hyperlink to the service. The operations tools among them (Grafana, RabbitMQ, LiteLLM, Phoenix) are listed only for users whose role holds `system:Operate`, such as the first administrator (`NEMESIS_USER`/`NEMESIS_PASSWORD`); see [the operations tools](authentication.md#the-operations-tools). For their own logins, refer to the environment variables set. To query Nemesis from your own code, see [Scripting](scripting.md).

**NOTE:** Grafana (with Prometheus metrics, Loki logs and Tempo traces) will only be available if you started with monitoring enabled (`--monitoring`).

![Nemesis services](images/nemesis-dashboard-services.png)

### Alternative: Kubernetes (k3d) Deployment

For production-like environments with autoscaling, Nemesis can also be deployed to a local Kubernetes cluster using k3d. This provides KEDA-driven autoscaling, Dapr operator-managed sidecars, and Helm-based configuration. See the [Kubernetes deployment guide](kubernetes.md) for full instructions.

```bash
./k8s/scripts/setup-cluster.sh       # Create cluster with Traefik, Dapr, KEDA
./k8s/scripts/deploy.sh install      # Deploy Nemesis
./k8s/scripts/verify.sh              # Verify deployment
```

### Step 7: Shutting Nemesis Down

To shutdown Nemesis, use the `nemesis-ctl.sh` script's `stop` or `clean` commands ***with the same arguments you used to start it***. For example, if you started it with monitoring or LLM support enabled, then run the following:
- To stop Nemesis containers:
```bash
./tools/nemesis-ctl.sh stop prod --monitoring --llm
```

- To stop Nemesis containers and delete their associated volumes:
```bash
./tools/nemesis-ctl.sh clean prod --monitoring --llm
```

`start`, `stop` and `clean` also take service names after the options to act on only those services (and their Dapr sidecars), e.g. `./tools/nemesis-ctl.sh stop prod web-api`; see [Acting on some services only](docker_compose.md#acting-on-some-services-only).
