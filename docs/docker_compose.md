# Deploying Nemesis with Docker Compose

In general, we recommend that people use the `./tools/nemesis-ctl.sh` script to deploy Nemesis. However, more complex deployment scenarios will require understanding how to deploy Nemesis components manually using Docker Compose. The documentation below details how you can launch Nemesis in a variety

## Settings the start scripts derive

Besides the settings in `.env`, compose.yaml requires some that `./tools/nemesis-ctl.sh` and the nemesis CLI derive every time they start Nemesis, and never write to `.env`:

| Setting | What the start scripts set it to |
|---|---|
| `S3_ACCESS_KEY_<SERVICE>`, `S3_SECRET_KEY_<SERVICE>` (one pair per service that uses the object store: `WEB_API`, `FILE_ENRICHMENT`, `DOCUMENT_CONVERSION`, `AGENTS`, `DECOMPILER`, `DOTNET`, `TITUS`, `HOUSEKEEPING`, `ARCHIVE_WORKER`) | The bundled SeaweedFS: access key `<S3_ACCESS_KEY>-<service>` (e.g. `-web-api`) and secret key the SHA-256 (hex) of `<service>:<S3_SECRET_KEY>`. An external store: `S3_ACCESS_KEY` and `S3_SECRET_KEY` for every service. |
| `S3_PROXY_URL` | Empty for the bundled SeaweedFS; for an external store, `http://storage:<EGRESS_PROXY_STORAGE_PASSWORD, URL-encoded>@egress-proxy:3129`. |
| `DAPR_TRUST_ANCHORS` | The Dapr sidecars' root certificate, `infra/dapr/pki/ca.crt` (the start scripts create `infra/dapr/pki` on the first start). |

Without them, `docker compose up` refuses to start and names each missing setting. Export them yourself before running the commands below, or start Nemesis with the start scripts. To rebuild and restart services after changing their code, run `./tools/nemesis-ctl.sh start dev --build` (with the profiles the stack runs with): compose rebuilds the images from cache and recreates only the containers that changed. To rebuild and recreate only some services, name them after the options, e.g. `./tools/nemesis-ctl.sh start prod --build frontend web-api`.

## Database logins

Each component logs in to PostgreSQL as its own role with its own generated password, `NEMESIS_<NAME>_DB_PASSWORD` in `.env` (see [Database roles](database_roles.md)): a Dapr sidecar's environment, which is its app's secret store, holds `POSTGRES_USER` and `POSTGRES_PASSWORD` of its app's role (`nemesis_web`, `nemesis_enrichment`, ...), and the state store's URL logs in as `nemesis_dapr`; Hasura, LiteLLM, Phoenix and postgres-exporter have URLs with their own roles. Only the `postgres` container gets the owner's credentials (`POSTGRES_USER`, `POSTGRES_PASSWORD`, used to create the database) and every role's password, which its init scripts set when its data volume is first created: change them only on a new deployment. Where a password goes into a URL, the start scripts also export a URL-encoded copy (`<NAME>_URLENC`); compose uses the plain value without it, which works for the generated (letters and digits) passwords.

## Acting on some services only

`start`, `stop` and `clean` (of `./tools/nemesis-ctl.sh` and the nemesis CLI) take compose service names after the environment, in any order with the options. With none, they act on every service. With some, only on those and their companions: each one's Dapr sidecar (`web-api` brings `web-api-dapr`, which runs in its network namespace) and file-enrichment's replicas (`file-enrichment-2`, ...). The other containers are left alone (no `--remove-orphans`).

- `start` builds them (with `--build`) and recreates them; compose also starts the services they depend on if they aren't running.
- `stop` removes their containers (`docker compose down SERVICE...`).
- `clean` removes their containers and anonymous volumes, then the named volumes that no other service uses, of any profile: `clean prod postgres` deletes the database's volume, while `clean prod scheduler` keeps `scheduler_data`, which `scheduler-init` uses too. (Plain `docker compose down --volumes SERVICE` would also delete the volumes of the services it depends on.)

A name the environment and profiles don't define stops the command before it does anything, listing the valid names; a profile's services need its flag (`grafana` needs `--monitoring`).

```bash
./tools/nemesis-ctl.sh start prod --build frontend
./tools/nemesis-ctl.sh stop prod web-api           # web-api and web-api-dapr
./tools/nemesis-ctl.sh clean prod --monitoring grafana
```

## Use Published Production Docker Images

### Step 1 - Configure environment variables
```bash
cp env.example .env
vim .env
```
Every setting in `.env` is required (compose refuses to start without one, naming it); keep each line, changing only its value.

### Step 2 - Pull and start the images

The examples below show various ways you can pull and start Nemesis.

**Example 1: Start production images (no monitoring)**
```bash
docker compose -f compose.yaml up -d
```

**Example 2: Start production images + monitoring**
```bash
NEMESIS_MONITORING=enabled \
docker compose \
  -f compose.yaml \
  --profile monitoring \
  up -d
```

**Example 3: Start production images + monitoring + LLM agents**
```bash
NEMESIS_MONITORING=enabled \
docker compose \
  -f compose.yaml \
  --profile monitoring \
  --profile llm \
  up -d
```


## Building and Using Production Images Locally

The build files include the python base images (`compose.base.yaml`), so compose builds them as needed: there is no
separate step.

### Build & then start production images
**Example 4: Build & then start production images without monitoring**
```bash
docker compose \
  -f compose.yaml \
  -f compose.prod.build.yaml \
  up --build -d
```

**Example 5: Build & then start production images with monitoring**
```bash
NEMESIS_MONITORING=enabled \
docker compose \
  -f compose.yaml \
  -f compose.prod.build.yaml \
  --profile monitoring \
  up --build -d
```


## Building and Using Development Images

Development images are not published and must be built locally. If you make any local modifications to project code, you need to build + run the development images.

The easiest method to build + run dev images is to just use the `dev` target instead of `prod` with `./tools/nemesis-ctl.sh` :
```bash
./tools/nemesis-ctl.sh start dev [--monitoring] [--llm] [--seed]
```

`--seed` (dev only; `nemesis start dev --seed` too) writes test accounts and example projects for trying the roles. There is one account per role: `admin`, `support`, `pm`, `manager` and `operator` are granted the system role of that name, and `lead` is an Operator with Lead in every project. Each account's password is its name (`admin`:`admin`). Their passwords and roles are reset at every start with `--seed`.

The example projects are:
- `example-active`: running. operator, manager, pm and support each hold the project role of their name.
- `example-retention`: ended and in its retention, with the same grants. Only support and lead still read its data.
- `example-unassigned`: no grants. Holders of `projects:ViewAll` see its details only.

A project is written only when it is missing, so your changes to it last. Without `--seed`, nothing is written, and accounts written earlier stay as they are.

In dev, code changes take effect without a rebuild: the Python services reload from bind-mounted source and the frontend runs Vite's dev server. The start also runs `docker compose watch` in the background (its log path is printed; `stop` and `clean` end it), which rebuilds a service when its `pyproject.toml`, `uv.lock`, `package.json`, `package-lock.json` or Dockerfile changes, and titus-scanner or dotnet-service when any of their source does (`develop.watch` in `compose.override.yaml`). Running compose by hand, `docker compose watch --no-up` does the same.

### Step 1 - Configure environment variables
```bash
cp env.example .env
vim .env
```
Every setting in `.env` is required (compose refuses to start without one, naming it); keep each line, changing only its value.

### Step 2 - Build and start dev images
**Example 6: Build and start dev images without monitoring (implicitly merges compose.yaml and compose.override.yaml)**
```bash
docker compose up -d
# Optional: rebuild services when their dependencies change (Ctrl-C stops watching, not the services)
docker compose watch --no-up
```

**Example 7: Build and start dev images with monitoring**
```bash
NEMESIS_MONITORING=enabled \
docker compose \
  --profile monitoring \
  up -d
```
