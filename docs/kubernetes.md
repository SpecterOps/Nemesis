# Kubernetes Deployment

Deploy Nemesis to a lightweight Kubernetes cluster using either [k3d](https://k3d.io/) (k3s-in-Docker) or native [k3s](https://k3s.io/), with Dapr operator-managed sidecars and KEDA event-driven autoscaling.

!!! tip
    For cloud deployment on AWS, see the [EKS Deployment Guide](eks.md).

!!! note
    Docker Compose remains the primary development environment. Kubernetes deployment is additive and intended for production-like environments and autoscaling testing. See the [quickstart guide](quickstart.md) for Docker Compose setup.

**System requirements** are the same as Docker Compose (4 cores, 12+ GB RAM, 100 GB disk).

## Quick Start (k3d)

k3d runs k3s inside Docker containers — ideal for local development and testing.

### Prerequisites

| Tool | Install |
|------|---------|
| [k3d](https://k3d.io/) | `curl -s https://raw.githubusercontent.com/k3d-io/k3d/main/install.sh \| bash` |
| [kubectl](https://kubernetes.io/docs/tasks/tools/) | See docs |
| [Helm](https://helm.sh/) | `curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 \| bash` |
| Docker | Must be running |

Dapr and KEDA are installed automatically via Helm by the setup script.

### Setup

```bash
# 1. Create cluster with Traefik, Dapr, and KEDA
./k8s/scripts/setup-cluster-k3d.sh

# 2. Deploy using pre-built images from ghcr.io
./k8s/scripts/deploy.sh install

# 3. Verify everything is running
./k8s/scripts/verify.sh

# Access Nemesis at https://localhost:7443 and sign in as the first administrator, user nemesis, with the generated password:
#   kubectl get secret nemesis-secrets -n nemesis -o jsonpath='{.data.NEMESIS_PASSWORD}' | base64 -d
# The operations tools (Grafana, RabbitMQ, LiteLLM, Phoenix) open from Help for users with system:Operate
# (the administrator has it)
```

### Teardown

```bash
# Delete cluster (preserves registry for faster rebuilds)
./k8s/scripts/teardown-cluster-k3d.sh

# Delete cluster AND registry
./k8s/scripts/teardown-cluster-k3d.sh --registry
```

## Quick Start (k3s)

k3s runs natively on the host — suited for VMs, bare-metal servers, and production-like environments where Docker is not available or desired.

### Prerequisites

| Tool | Install |
|------|---------|
| [kubectl](https://kubernetes.io/docs/tasks/tools/) | See docs |
| [Helm](https://helm.sh/) | `curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 \| bash` |
| curl | System package manager |

Docker is **not** required. k3s uses containerd directly.

Dapr and KEDA are installed automatically via Helm by the setup script.

### Setup

```bash
# 1. Install k3s and configure Traefik, Dapr, KEDA
./k8s/scripts/setup-cluster-k3s.sh

# 2. Deploy using pre-built images from ghcr.io
./k8s/scripts/deploy.sh install

# 3. Verify everything is running
./k8s/scripts/verify.sh

# Access Nemesis at https://localhost:7443 and sign in as the first administrator, user nemesis, with the generated password:
#   kubectl get secret nemesis-secrets -n nemesis -o jsonpath='{.data.NEMESIS_PASSWORD}' | base64 -d
# The operations tools (Grafana, RabbitMQ, LiteLLM, Phoenix) open from Help for users with system:Operate
# (the administrator has it)
```

### Teardown

```bash
# Remove everything including k3s
./k8s/scripts/teardown-cluster-k3s.sh

# Remove only Nemesis and Helm releases, keep k3s running
./k8s/scripts/teardown-cluster-k3s.sh --keep-k3s
```

## Building Locally

The `--build` flag auto-detects the cluster type and uses the appropriate method:

- **k3d**: Builds images and pushes to the k3d local registry
- **k3s**: Builds images and loads them into k3s containerd via `k3s ctr images import`

Both require Docker to build images.

```bash
# Deploy using locally built images (auto-detects k3d or k3s)
./k8s/scripts/deploy.sh install --build

# Or build images separately:
./k8s/scripts/build-and-push-k3d.sh           # k3d: push to local registry
./k8s/scripts/build-and-load-k3s.sh           # k3s: load into containerd

# Build specific services only
./k8s/scripts/build-and-push-k3d.sh web-api frontend
./k8s/scripts/build-and-load-k3s.sh web-api frontend
```

!!! note
    k3s `--build` requires Docker on the same host to build images. The images are exported via `docker save` and imported into k3s containerd. The pods use `imagePullPolicy: Never` to ensure they use the locally-loaded images.

## Deploy Script

```
./k8s/scripts/deploy.sh <action> [options]

Actions:
  install       Install or upgrade Nemesis
  uninstall     Remove Nemesis
  status        Show deployment status

Options:
  --build        Build images locally before deploying (k3d or k3s)
  --monitoring   Enable monitoring (deferred)
  --dry-run      Render templates without deploying
  --values FILE  Additional Helm values file
  --set KEY=VAL  Override a specific value
```

### Examples

```bash
# Deploy with ghcr.io images
./k8s/scripts/deploy.sh install

# Deploy with locally built images (k3d or k3s)
./k8s/scripts/deploy.sh install --build

# Passwords are generated on install and kept on upgrades; to set your own instead:
./k8s/scripts/deploy.sh install \
  --set credentials.postgres.password=StrongPass \
  --set credentials.rabbitmq.password=StrongPass \
  --set credentials.s3.secretKey=StrongPass

# Disable autoscaling
./k8s/scripts/deploy.sh install --set autoscaling.enabled=false

# Preview rendered templates
./k8s/scripts/deploy.sh install --dry-run

# Custom values file
./k8s/scripts/deploy.sh install --values my-values.yaml
```

## Architecture

### Key Differences from Docker Compose

| Aspect | Docker Compose | Kubernetes |
|--------|---------------|------------|
| Dapr sidecars | Manual `-dapr` containers | Operator-injected via pod annotations |
| Dapr control plane | Standalone scheduler (also serves actor placement) | Helm-installed Dapr (scheduler serves placement) |
| Secrets | `.env` file + `secretstores.local.env` | K8s Secrets (env and a mounted `secrets.json`) + `secretstores.local.file`; no pod reads the Kubernetes API for secrets |
| Reverse proxy | Traefik container with file-provider routes (infra/traefik/config/routes.yml) | Traefik with IngressRoute CRDs |
| Autoscaling | Manual `docker compose up --scale` | KEDA ScaledObjects on RabbitMQ queue depth (archive-worker: on PostgreSQL, from zero) |
| Connection pooling | Per-service pools only | PgBouncer (transaction mode) between services and PostgreSQL; per-pod pools only with RDS (`postgres.mode: rds`) |
| Service discovery | Docker DNS | K8s Service DNS |

### What the Setup Scripts Install

Both `setup-cluster-k3d.sh` and `setup-cluster-k3s.sh` install the same Helm components:

- **Traefik** (Helm chart v43.0.0, Traefik v3.8.0) — reverse proxy with TLS termination
- **Dapr** (Helm chart v1.19.3) — sidecar injection, pub/sub, workflows, secrets
- **KEDA** (Helm chart v2.21.2) — event-driven autoscaling from RabbitMQ queue depth (and PostgreSQL for archive-worker)

Both run Kubernetes v1.36 (k3s v1.36.8+k3s1; `K3S_IMAGE` for k3d, `K3S_VERSION` for k3s), the newest minor KEDA 2.21 supports.

All versions are pinned for reproducibility.

### Client addresses at Traefik

The chart's rate limit (`ingress.rateLimit`, a Traefik Middleware on every route) and web-api's sign-in lockout count requests per client address, which web-api takes from the `X-Forwarded-For` header Traefik sets. Traefik only sees the client's real address when its Service has `externalTrafficPolicy: Local`; with the default, `Cluster`, traffic is source-NATed and every client looks like a node, so they all share one rate limit and one lockout. `setup-cluster-k3s.sh` installs Traefik with `externalTrafficPolicy: Local`. If you install Traefik yourself (or use the EKS script, whose NLB forwards to node ports), set it on Traefik's Service, for example:

```bash
helm upgrade traefik traefik/traefik -n kube-system --reuse-values --set "service.spec.externalTrafficPolicy=Local"
```

### k3d vs k3s

| Aspect | k3d | k3s |
|--------|-----|-----|
| Runtime | k3s inside Docker containers | Native on host |
| Docker required | Yes | No (uses containerd) |
| Local image builds | Via k3d local registry | Via `k3s ctr images import` |
| Traefik service type | NodePort (mapped via k3d port) | LoadBalancer (built-in ServiceLB/Klipper) |
| Default HTTPS port | 7443 | 7443 |
| Best for | Local dev, CI | VMs, bare-metal, production-like |

### KEDA Autoscaling

KEDA monitors RabbitMQ queue depth and CPU utilization to scale services automatically:

| Service | Trigger | Threshold | Min | Max | Cooldown |
|---------|---------|-----------|-----|-----|----------|
| file-enrichment | Queue: `files-new_file` | 10 messages | 1 | 5 | 60s |
| document-conversion | Queue: `files-document_conversion_input` | 5 messages | 1 | 5 | 60s |
| titus-scanner | Queue: `titus-titus_input` | 10 messages | 1 | 5 | 60s |
| dotnet-service | Queue: `dotnet-dotnet_input` | 5 messages | 1 | 3 | 60s |
| gotenberg | CPU utilization | 70% | 1 | 3 | 120s |
| archive-worker | PostgreSQL: `SELECT public.archive_worker_demand()` | 1 | 0 | 3 | 600s |

All thresholds are configurable in `values.yaml` under `autoscaling`.

archive-worker scales to zero when no archive work is waiting (`autoscaling.archiveWorker`). KEDA runs the
`public.archive_worker_demand()` function every `pollingInterval` seconds: it returns the archive work waiting for a
worker (an integer; 0 means none), and KEDA runs `ceil(demand / targetDemand)` replicas, at least one while demand is
above 0. The last replica goes after `cooldownPeriod` seconds without demand (10 minutes by default), and replicas
are removed no faster than `scaleDownStabilization` allows. KEDA connects to PostgreSQL directly (not through
PgBouncer, whose transaction pooling breaks KEDA's prepared statements) as `nemesis_keda`, a login that may only
connect and execute that function (`files/05-keda-role.sh`; its password `credentials.kedaDbPassword` is generated
when empty). With `autoscaling.archiveWorker.enabled: false` it runs `archiveWorker.replicas` replicas.

!!! tip
    Queue names are created by Dapr as `{consumerID}-{topic}`. Verify actual queue names in the RabbitMQ management UI after first deployment and update `values.yaml` if they differ. Gotenberg uses CPU-based scaling (not queue-based) since it receives synchronous HTTP requests rather than consuming from a queue.

### PgBouncer Connection Pooling

PgBouncer sits between all services (including Dapr sidecars) and PostgreSQL, multiplexing hundreds of client connections onto a small pool of real database connections. This prevents connection exhaustion during KEDA autoscaling when many pod replicas open connections simultaneously.

- **Pool mode:** transaction — connections are returned to the pool after each transaction
- **Max client connections:** 500 (configurable in `values.yaml`)
- **Default pool size:** 20 real PostgreSQL connections

All services connect to `pgbouncer:5432` instead of `postgres:5432`. The `postgres` service remains unchanged and is only accessed by PgBouncer directly (and by LiteLLM, Phoenix and postgres-exporter, for their own databases and statistics, and by housekeeping, whose cleanup locks are session advisory locks that transaction pooling would break).

Every component logs in as its own database role, with its own password (`credentials.*DbPassword`, generated on install), never as the owner `nemesis`, whose password only the `postgres` pod gets: see [Database roles](database_roles.md). PgBouncer itself holds one password, its `auth_user`'s (`nemesis_pgbouncer`, the only entry in its `userlist.txt`), and looks up the other roles' through `auth_query = SELECT * FROM pgbouncer.user_lookup($1)`, run in the main database (`auth_dbname`). With `llm.enabled` it also routes the `phoenix` and `litellm` databases, for the agents service, which logs in there as `nemesis_agents` and may only call one function in each ([Database access](agents.md#database-access)). Each Dapr app's sidecar mounts its own secrets file (`nemesis-dapr-secrets-<app>`) with its app's role only; the state store logs in as `nemesis_dapr`, its tables in the schema `dapr`, and only the sidecars of file-enrichment, document-conversion and archive-worker load it.

With `postgres.mode: rds` (EKS, [AWS Managed Services](eks.md#optional-aws-managed-services)) neither PostgreSQL nor
PgBouncer is deployed: the services and their sidecars connect straight to RDS with IAM tokens, each with its own pool.

### Network Policies and Service Accounts

`templates/security/networkpolicies.yaml` denies all ingress in the namespace and then allows only the
connections Nemesis makes: Traefik (kube-system) to the routed services, each app to the data stores it uses
(PgBouncer, RabbitMQ, SeaweedFS S3, Hasura), the agents service to web-api's port (its MCP server), LiteLLM and
Phoenix, Dapr sidecar to sidecar on the internal gRPC port 50002 for
service invocation, KEDA to RabbitMQ, and Prometheus/Alloy/Grafana/OpenTelemetry inside the monitoring stack.
The Dapr sidecar API ports (3500, 50001) are reachable from no other pod, and SeaweedFS's master, volume and filer
servers listen on loopback only. Each app has its own S3 keys in its environment, allowed only what it does on the
bucket ([Object store identities](network.md#object-store-identities)). The parser pods (file-enrichment, document-conversion, titus-scanner, dotnet-service) may only
open connections inside the namespace, to the Dapr control plane and to DNS; Gotenberg only to DNS, its sidecar's
Dapr control plane ports (sentry 50001, operator 6500, scheduler 50006: `networkPolicies.daprControlPlane.ports`)
and the trace collector. archive-worker (it opens attacker-supplied archives) only to DNS, the Dapr control plane,
PgBouncer, the object store, the sidecars it talks to and the trace collector, whatever `networkPolicies.egress`
says ([The archive worker](network.md#the-archive-worker)). folder-watcher (with `mountedContainers.enabled`) only to DNS, the Dapr control plane, file-enrichment's
sidecar and the trace collector ([The folder watcher](network.md#the-folder-watcher)). KEDA reaches PostgreSQL (5432) for archive-worker's
scaler. The matrix is in the template; settings are under `networkPolicies`
in `values.yaml` (`enabled`, the Traefik namespace, `extraIngressFrom`, `egress.extraCidrs`,
`egress.extraRules` per app).

Nothing but the **egress proxy** (`egressProxy` in `values.yaml`, see [Network Isolation and the Egress
Proxy](network.md)) reaches the internet. LiteLLM (model providers), alerting (Apprise) and
Titus secret validation use it, each as its own user that may only reach the hosts listed under
`egressProxy.allow` (nothing for LiteLLM and alerting by default, nothing for Titus, whose user exists
only while `titusScanner.env.enableValidation` is `"true"`); the proxy refuses private, loopback, link-local and CGNAT
destinations whatever the list says. Its users' passwords are generated into the `nemesis-egress-proxy` Secret. The
pods that used to reach the internet directly (alerting, LiteLLM, Phoenix, agents) get the parsers' egress
rules, and only the proxy's policy allows `0.0.0.0/0` (minus `egressProxy.blockedCidrs`) on `egressProxy.allowedPorts`.
For example, for OpenAI models and Slack notifications:

```bash
helm upgrade nemesis ./k8s/helm/nemesis --namespace nemesis --reuse-values \
  --set-string 'egressProxy.allow.llm=api.openai.com' \
  --set-string 'egressProxy.allow.alerting=hooks.slack.com'
```

The policies need a CNI that enforces them: k3s/k3d (built-in kube-router) does by default; on EKS enable
network policy in the VPC CNI add-on (`enableNetworkPolicy: "true"`; `setup-cluster-eks.sh` does, and verifies it),
otherwise they are silently ignored.

Every pod except Prometheus (which discovers pods through a namespaced Role) and the internal DNS resolver (below)
runs with `automountServiceAccountToken: false`, and each Dapr app has its own ServiceAccount with no RBAC. Dapr
components read their credentials from the `secretstores.local.file` store mounted into the sidecar, and the
sidecars' built-in Kubernetes secret store is disabled (`dapr.io/disable-builtin-k8s-secret-store`), so no
workload can read Kubernetes Secrets through the API.

### Internal DNS Resolver

The cluster DNS (CoreDNS in `kube-system`) forwards names it doesn't serve to upstream resolvers, so any pod that can
query it can send data out in DNS queries for names under a domain someone controls (DNS tunneling), whatever its
NetworkPolicies say about direct connections. The chart therefore runs its own resolver, `nemesis-dns`
(`templates/infra/internal-dns.yaml`, `internalDns` in `values.yaml`, on by default):

- A CoreDNS (`coredns/coredns`, pinned) whose Corefile answers only cluster names, with the `kubernetes` plugin:
  Services of the release namespace and of `internalDns.namespaces` (default `dapr-system`, whose sentry, operator
  and scheduler the Dapr sidecars dial) and reverse lookups. There is no general `forward`: every other name gets
  `REFUSED` at once (and is logged by the resolver, so a pod trying to resolve the internet shows up in its log).
  The one exception is EKS with IAM roles or RDS (`storage.s3.auth: iam`, `postgres.mode: rds`): exactly the
  regional STS name and the database's endpoint are forwarded to `internalDns.upstreamServers` (the VPC resolver),
  which the resolver may then reach on port 53 ([Network](network.md#aws-iam-roles-and-rds-eks)).
- Every Nemesis pod except the egress proxy uses it: `dnsPolicy: None` with a `dnsConfig` naming its Service
  address, the search domains `<namespace>.svc.cluster.local svc.cluster.local cluster.local` and `ndots:5` (the
  Dapr sidecars share their pod's DNS, so they resolve `dapr-sentry.dapr-system.svc.cluster.local` and the others
  through it). The egress proxy keeps the cluster DNS: it resolves the allowed internet destinations.
- With `networkPolicies.enabled`, the restricted pods may send DNS only to the resolver pods, and every other pod may
  reach anything except port 53 and DNS only through the resolver; so only the egress proxy (and the cluster's own
  components) query kube-dns. The resolver itself reaches only the Kubernetes API server
  (`internalDns.apiServer.cidrs`/`ports`, default any address on 443 and 6443; narrow it to your API server), and
  its upstream servers, if any. The `db-init` Job of `postgres.mode: rds` runs before the resolver exists on a first
  install, so it uses the cluster DNS, with a policy of its own (DNS, the STS endpoint and the database only).
- RBAC: the `kubernetes` plugin lists and watches Services, EndpointSlices and Namespaces cluster-wide even when
  `namespaces` limits the names it answers (it builds its caches with `NamespaceAll`), so a namespaced Role can't
  serve it. Its ServiceAccount gets a ClusterRole with `list`/`watch` on exactly those three resources (no Secrets,
  no Pods, no writes), and it is the only Nemesis pod besides Prometheus with an API token.
- It runs as non-root (65532) with a read-only root filesystem, RuntimeDefault seccomp and only the
  `NET_BIND_SERVICE` capability (the image's binary carries it as a file capability and can't be executed without
  it), listening on the unprivileged port 1053 behind its Service's port 53.

The pods' `dnsConfig` needs the resolver's address when the chart renders, so its Service has a fixed ClusterIP,
which must be a free address in the cluster's service CIDR. With `internalDns.clusterIP` empty (the default) the
chart uses the address the installed Service already has (a ClusterIP can't change), else the kube-dns Service's
address with the last octet replaced by 53, which is in the same CIDR: `10.43.0.53` on k3s/k3d (service CIDR
`10.43.0.0/16`), `172.20.0.53` or `10.100.0.53` on EKS. Without access to the cluster (`helm template`,
client-side `--dry-run`) it falls back to `internalDns.fallbackClusterIP` (`10.43.0.53`). Set `internalDns.clusterIP`
if that address is taken or kube-dns has an unusual address (IPv6 needs it set).

`internalDns.enabled: false` puts every pod back on the cluster DNS (no `dnsPolicy`/`dnsConfig`) and the restricted
pods' DNS policies back on kube-dns.

### Gotenberg Hardening

Gotenberg converts attacker-supplied Office documents (LibreOffice) and Nemesis-generated HTML (Chromium). Besides its
NetworkPolicy, it runs as the image's non-root user (1001, without the root supplementary group the image gives it)
with a read-only root filesystem, no capabilities, no privilege escalation and RuntimeDefault seccomp. It writes only
to two in-memory `emptyDir` volumes: `/tmp` (uploads, output, the LibreOffice profile and Chromium's user data;
`gotenberg.tmpSizeLimit`, 512Mi) and its home directory (Chromium's crash reports dir and the fontconfig cache;
`gotenberg.homeSizeLimit`, 64Mi). Both count against its 2Gi memory limit. Only the two routes Nemesis calls are
useful (`/forms/libreoffice/convert`, `/forms/chromium/convert/html`): the PDF engine routes and the PDF stages are
disabled (`--pdf-disable-routes`, `--pdf-disable-stages`), as are `downloadFrom` and webhooks; the renderers may not
load anything over the network. Docker Compose runs it the same way (`compose.yaml`).

### Helm Chart Structure

```
k8s/helm/nemesis/
├── Chart.yaml
├── values.yaml              # All configuration
├── values-dev.yaml          # Local registry overrides (k3d)
├── values-dev-k3s.yaml      # Local image overrides (k3s)
├── files/                   # Static files (SQL, configs)
└── templates/
    ├── _helpers.tpl
    ├── namespace.yaml
    ├── secrets.yaml
    ├── configmap-*.yaml
    ├── dapr/                # Dapr CRDs (secretstore, statestore, pubsub, configs)
    ├── infra/               # PostgreSQL, RabbitMQ, SeaweedFS, Hasura, egress proxy, internal DNS resolver
    ├── apps/                # Application deployments + services
    ├── ingress/             # Traefik IngressRoute + middleware
    ├── keda/                # KEDA ScaledObjects + TriggerAuthentication
    ├── security/            # NetworkPolicies, per-app ServiceAccounts
    └── tests/               # Helm test pod
```

## Operations

### Check Status

```bash
kubectl get pods -n nemesis
kubectl get svc -n nemesis
kubectl get components.dapr.io -n nemesis
kubectl get scaledobject -n nemesis

# Or use the deploy script
./k8s/scripts/deploy.sh status
```

### View Logs

```bash
kubectl logs -f deployment/web-api -n nemesis
kubectl logs -f deployment/file-enrichment -n nemesis
kubectl logs -f deployment/file-enrichment -c daprd -n nemesis  # Dapr sidecar
```

### Run Helm Tests

```bash
helm test nemesis -n nemesis
```

## Configuration

All configuration is in `k8s/helm/nemesis/values.yaml`. Key sections:

| Section | Description |
|---------|-------------|
| `credentials.*` | PostgreSQL, RabbitMQ, S3 (SeaweedFS), Hasura, chatbot DB passwords, the Dapr API token and the apps' sidecar tokens (`credentials.*AppApiToken`); generated on install when empty (no defaults) and kept on upgrades |
| `nemesis.*` | URL, log level, retention defaults |
| `autoscaling.*` | KEDA scaling thresholds and limits |
| `fileEnrichment.*` | File enrichment replicas, resources, env vars |
| `archiveWorker.*` | Archive worker: slots, scratch size (`scratchMb`), resources, env vars (see [Enrichment Configuration](enrichment_configuration.md#archive-worker)) |
| `mountedContainers.*`, `folderWatcher.*` | The mounted containers folder (its PVC, `cleanupAfterProcessing`) and folder-watcher, which imports its files: one replica, settle and scan intervals, resources (see [Containers](containers.md#large-containers)) |
| `postgres.*` | Database image, storage, max connections |
| `pgbouncer.*` | Connection pooling image, pool size, max client connections |
| `rabbitmq.*` | Message queue image, storage |
| `storage.*` | Object store: `backend` (`seaweedfs` bundled, or `s3` external), `s3.endpoint`, `s3.region`, `s3.bucket` |
| `seaweedfs.*` | The bundled object store (SeaweedFS): image, volume size, resources |

### PostgreSQL Connection Tuning

All services but housekeeping connect through **PgBouncer** in transaction pooling mode, which multiplexes many client connections onto a small pool of real PostgreSQL connections. This prevents connection exhaustion during autoscaling.

Key settings (configurable in `values.yaml` under `pgbouncer`):

| Setting | Default | Description |
|---------|---------|-------------|
| `maxClientConn` | 2000 | Max simultaneous client connections PgBouncer accepts |
| `defaultPoolSize` | 60 | Real PostgreSQL connections per database |
| `minPoolSize` | 20 | Minimum idle PostgreSQL connections maintained |
| `reservePoolSize` | 15 | Extra connections when pool is exhausted |
| `poolMode` | transaction | Return connections to pool after each transaction |

Per-service pool settings are still configurable via environment variables:

- `DB_POOL_MAX_SIZE` (default: 20) — maximum connections per pod (to PgBouncer)
- `DB_POOL_MIN_SIZE` (default: 2) — minimum idle connections per pod (to PgBouncer)

With KEDA scaling to 5+ replicas across multiple services, PgBouncer keeps real PostgreSQL connections at ~60-75, well within the 300 `max_connections` limit.

## Deferred Features

The following will be added in future updates:

- **Monitoring stack** (Grafana, Prometheus, Tempo, Loki) — toggle: `monitoring.enabled`
- **LLM stack** (LiteLLM, Phoenix, Agents) — toggle: `llm.enabled`

The `values.yaml` toggles exist but no templates are generated yet.

## Troubleshooting

### Pods stuck in `CrashLoopBackOff`

Check infrastructure first — app pods depend on PostgreSQL, RabbitMQ, and SeaweedFS:
```bash
kubectl logs deployment/postgres -n nemesis
kubectl logs statefulset/rabbitmq -n nemesis
kubectl logs statefulset/seaweedfs -n nemesis
```

### Dapr sidecar not injecting

Verify the namespace label:
```bash
kubectl get ns nemesis --show-labels
```
Should include `dapr.io/inject=true`.

### KEDA not scaling

Verify queue names match what Dapr created:
```bash
kubectl port-forward svc/rabbitmq 15672:15672 -n nemesis
# Open http://localhost:15672 and check queue names
```
Update queue names in the `autoscaling.*` section of `values.yaml` if names differ.

### Connection pool exhaustion

If you see `FATAL: sorry, too many clients already` in PostgreSQL logs:

1. Check PgBouncer stats (as its `stats_users` member, `nemesis_pgbouncer`): `kubectl exec deployment/pgbouncer -n nemesis -- env PGPASSWORD="$(kubectl get secret nemesis-secrets -n nemesis -o jsonpath='{.data.NEMESIS_PGBOUNCER_DB_PASSWORD}' | base64 -d)" psql -U nemesis_pgbouncer -h 127.0.0.1 -p 5432 pgbouncer -c "SHOW POOLS;"`
2. Check PostgreSQL connections: `kubectl exec deployment/postgres -n nemesis -- psql -U nemesis -d enrichment -c "SELECT count(*) FROM pg_stat_activity;"`
3. Check per-service pool stats: port-forward to file-enrichment and hit `/system/pool-stats`
4. Tune PgBouncer: increase `pgbouncer.defaultPoolSize` in `values.yaml` (adds more real PostgreSQL connections)
5. Tune per-pod pools: reduce `DB_POOL_MAX_SIZE` env var to lower client connections to PgBouncer
