# Deploying Nemesis with Docker Compose

In general, we recommend that people use the `./tools/nemesis-ctl.sh` script to deploy Nemesis. However, more complex deployment scenarios will require understanding how to deploy Nemesis components manually using Docker Compose. The documentation below details how you can launch Nemesis in a variety

## Settings the start scripts derive

Besides the settings in `.env`, compose.yaml requires some that `./tools/nemesis-ctl.sh` and the nemesis CLI derive every time they start Nemesis, and never write to `.env`:

| Setting | What the start scripts set it to |
|---|---|
| `S3_ACCESS_KEY_<SERVICE>`, `S3_SECRET_KEY_<SERVICE>` (one pair per service that uses the object store: `WEB_API`, `FILE_ENRICHMENT`, `DOCUMENT_CONVERSION`, `AGENTS`, `DECOMPILER`, `DOTNET`, `TITUS`, `HOUSEKEEPING`) | The bundled SeaweedFS: access key `<S3_ACCESS_KEY>-<service>` (e.g. `-web-api`) and secret key the SHA-256 (hex) of `<service>:<S3_SECRET_KEY>`. An external store: `S3_ACCESS_KEY` and `S3_SECRET_KEY` for every service. |
| `S3_PROXY_URL` | Empty for the bundled SeaweedFS; for an external store, `http://storage:<EGRESS_PROXY_STORAGE_PASSWORD, URL-encoded>@egress-proxy:3129`. |
| `DAPR_TRUST_ANCHORS` | The Dapr sidecars' root certificate, `infra/dapr/pki/ca.crt` (the start scripts create `infra/dapr/pki` on the first start). |

Without them, `docker compose up` refuses to start and names each missing setting. Export them yourself before running the commands below, or start Nemesis with the start scripts. To rebuild and restart services after changing their code, run `./tools/nemesis-ctl.sh start dev --build` (with the profiles the stack runs with): compose rebuilds the images from cache and recreates only the containers that changed.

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

### Step 1 - Build base images
```bash
docker compose -f compose.base.yaml build
```

### Step 2 - Build & then start production images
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
./tools/nemesis-ctl.sh start dev [--monitoring] [--llm]
```

### Step 1 - Configure environment variables
```bash
cp env.example .env
vim .env
```
Every setting in `.env` is required (compose refuses to start without one, naming it); keep each line, changing only its value.

### Step 2 - Build base images
```bash
docker compose -f compose.base.yaml build
```

### Step 3 - Build and start dev images
**Example 6: Build and start dev images without monitoring (implicitly merges compose.yaml and compose.override.yaml)**
```bash
docker compose up -d
```

**Example 7: Build and start dev images with monitoring**
```bash
NEMESIS_MONITORING=enabled \
docker compose \
  --profile monitoring \
  up -d
```