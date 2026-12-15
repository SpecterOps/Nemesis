# Network Isolation and the Egress Proxy

Nemesis opens attacker-supplied files. So no container reaches the internet directly: the few that need it go
through the egress proxy, which allows only the destinations you list.

## Networks (Docker Compose)

| Network | Routed off the host | Members |
|---------|---------------------|---------|
| `edge` | yes | `traefik` (its published port) and `egress-proxy` (its way out) |
| `internal` | no | every service, including `traefik` and `egress-proxy` |

Services on `internal` reach each other on any port, but nothing off the host, including DNS. Most internal
services require credentials (database, broker and S3 passwords, the Dapr API token). The Dapr sidecars and the
Scheduler accept only mTLS connections from each other, with certificates from Dapr's Sentry (see
[Dapr sidecar identities](#dapr-sidecar-identities)). Each component logs in to PostgreSQL as its own role and holds
only that role's password; only the `postgres` container has the owner's (see [Database roles](database_roles.md)). SeaweedFS serves only S3, which needs keys (see
[Object store identities](#object-store-identities)), and its metrics on the network. The apps' own HTTP ports
(web-api, file-enrichment and the others) don't require credentials yet.

Gotenberg, which renders attacker-supplied documents, runs locked down: non-root, read-only filesystem, no
capabilities, memory/CPU/process limits, and only the conversion routes Nemesis uses. Its renderers may not fetch
any URL. Code running inside it could still reach the services above.

## Dapr sidecar identities

The sidecars call each other over mTLS, as they do on Kubernetes. Each sidecar's certificate comes from the `sentry`
service, and Sentry signs it only for the app ID whose token the sidecar presents: its JWKS validator
(`infra/dapr/sentry/config.yaml`) replaces self-hosted Dapr's default, which signs a certificate for any app ID anyone
asks for. `nemesis start` (or `tools/nemesis-ctl.sh start`) makes the certificate authority and one token per app in
`infra/dapr/pki/` for each deployment (see its README), and each sidecar mounts only its own token. A container on
`internal` can't call a sidecar without a certificate, and one sidecar can't pass itself off as another app.

Dapr's access checks rely on that identity. Each app's Dapr configuration lets only its callers invoke it, and its
sidecar refuses every other caller's certificate:

| App | May be invoked by |
| --- | --- |
| web-api | file-enrichment, document-conversion, titus-scanner, dotnet-service, decompiler-service, agents: only the project key route (`/internal/object-keys`); housekeeping: only `/internal/projects/expunge` |
| file-enrichment, decompiler-service | web-api; housekeeping: only `/internal/projects/expunge` |
| document-conversion | housekeeping: only `/internal/projects/expunge` |
| housekeeping | web-api |
| agents | web-api, alerting; housekeeping: only `/internal/projects/expunge` |
| gotenberg | web-api, file-enrichment, document-conversion |
| alerting, titus-scanner, dotnet-service | no app |

(`infra/dapr/configuration/`; Helm builds its configurations and the sidecars' NetworkPolicies from one list,
`nemesis.daprInvokeCallers`.) The workflow access policy (`infra/dapr/components/workflow_access.yaml`;
Helm: `templates/dapr/workflow-access-policy.yaml`) lets no app start, read, signal, terminate, purge or rerun
another app's workflows or schedule its activities; each app runs and manages only its own.

web-api, agents, file-enrichment, document-conversion, decompiler-service and housekeeping check the token their sidecar
presents
(`APP_API_TOKEN`) on their internal routes, so a container that reaches their app port directly can't call those
routes. Each has its own token, held only by the app and its sidecar: `DAPR_APP_API_TOKEN` (web-api),
`AGENTS_APP_API_TOKEN`, `FILE_ENRICHMENT_APP_API_TOKEN`, `DOCUMENT_CONVERSION_APP_API_TOKEN`,
`DECOMPILER_APP_API_TOKEN` and `HOUSEKEEPING_APP_API_TOKEN` (on Kubernetes: `credentials.daprAppApiToken`,
`credentials.agentsAppApiToken`, `credentials.fileEnrichmentAppApiToken`, `credentials.documentConversionAppApiToken`,
`credentials.decompilerAppApiToken` and `credentials.housekeepingAppApiToken`, generated when empty). An app without its token configured refuses its internal
routes. The other apps hold the Dapr API token (`DAPR_API_TOKEN`), which their sidecars accept only on loopback.

## Object store identities

The bundled SeaweedFS listens on the network only for S3 (8333) and its Prometheus metrics (9324). Its master, volume
and filer servers, which check no credentials (the filer lists and serves every stored file), listen on loopback, and
its Iceberg and Lance catalogs are off. Its S3 gRPC port takes admin calls only from inside the container.

Every service that stores or reads files has its own S3 identity, allowed only what it does on the bucket
(`infra/seaweedfs/entrypoint.sh`; Helm serves a copy):

| Service | Actions |
| --- | --- |
| web-api | read, write (incl. delete), list |
| file-enrichment, document-conversion, agents, decompiler, dotnet | read, write |
| titus | read |
| housekeeping | list, write (delete) |

No identity may do more than these (the store creates its bucket itself, through its master on loopback).
`S3_ACCESS_KEY` and `S3_SECRET_KEY` only derive each service's keys: access key `<S3_ACCESS_KEY>-<service>`, secret key the SHA-256 of
`<service>:<S3_SECRET_KEY>`. The start scripts (Helm: `nemesis-secrets`) put each service's own keys in its
environment and no others; no Dapr sidecar holds S3 keys. With an external store (`STORAGE_BACKEND=s3`) every service
uses the store's own keys: give Nemesis keys limited to its bucket.

On EKS with `storage.s3.auth: iam` (Kubernetes only) there are no keys at all: each service's ServiceAccount assumes
its own IAM role, allowed the same actions on the bucket's objects plus `s3:ListBucket` (without it a missing object
answers 403, not 404), and nothing else (`k8s/aws/managed-data.cfn.yaml`; see [EKS](eks.md#optional-aws-managed-services)).

## The egress proxy

Seven roles may use the proxy. Each client logs in as its own role:

| Role | Used by | Allowed by default |
|------|---------|--------------------|
| `llm` | LiteLLM (model providers) | nothing |
| `alerting` | alerting (alert destinations) | nothing |
| `titus` | Titus secret validation (only with `ENABLE_VALIDATION=true`) | nothing |
| `symbols` | decompiler-service (PDBs from symbol stores) | `msdl.microsoft.com` and its Azure blob download shards, exactly those that exist (a regex: `vsblobprodscussu1shard1`-`24`, `vsblobprodscussu5shard1`-`90`); Microsoft's public store is enabled by default. With `nemesis start` and `[symbols]` stores: their hosts |
| `sso` | web-api (the single sign-on provider: its metadata, signing keys and token endpoint; only with `OIDC_ISSUER_URL` set) | nothing |
| `connectors` | web-api (a connector's OAuth requests: its metadata, client registration and token endpoint) and agents (the chatbot's calls to the connectors' MCP servers) | nothing |
| `storage` | every service that reads or writes files, for an external object store (`STORAGE_BACKEND=s3`; not used with the bundled SeaweedFS) | the host and port of `S3_ENDPOINT`; for an Amazon S3 endpoint also the bucket's virtual host (`<bucket>.s3.<region>.amazonaws.com`) |

The proxy always refuses:

- destinations not on the role's list (`403`);
- private, loopback, link-local (including cloud metadata), CGNAT and IPv6 local addresses, even when listed;
- ports other than 443 and 80 (`EGRESS_PROXY_ALLOWED_PORTS`);
- requests without the role's password (`407`). Nemesis generates the passwords (in `.env`).

The `storage` role is the exception for private addresses. An external object store is often on the LAN (a MinIO or
Ceph cluster), so this role has its own listener (port 3129) that may reach private addresses. It may reach only exact
host names or IPv4 addresses (no wildcards), on the store's own ports (`EGRESS_PROXY_STORAGE_PORTS`, default: the
endpoint's port), and never loopback, link-local (cloud metadata) or multicast addresses. The services use it only
for storage (`S3_PROXY_URL`, set by the start scripts), never for anything else.

The `sso` role has no such exception. The web API uses it only for its requests to the identity provider
(`OIDC_PROXY_URL`, set by `compose.yaml` and the chart), and a provider at a private address (one on the LAN, or
another container on the host) is refused like any other private destination. For such a provider, attach web-api to
a network that reaches it and set `OIDC_PROXY_URL` to empty, so that web-api connects to it directly. A Compose file
that does this for the development provider is `compose.dev-idp.yaml`. The browser never uses the proxy: users reach
the provider's sign-in page themselves.

The `connectors` role has no such exception either. An admin adds connectors in Settings > Connectors ([Connectors](authentication.md#connectors)), and none of them
is reachable until its host is on the role's list: add each connector's host, and its authorization server's host
when that differs. The web API and the agents use the role only for those requests (`CONNECTORS_PROXY_URL`, set by
`compose.yaml` and the chart). A connector at a private address is refused.

### When you change something that reaches the internet

Nothing reaches a new destination until its host is on the right list. When you:

| Change | Also update (`.env` or `nemesis.toml`'s `[egress]` / Helm values) | Example |
|---|---|---|
| Add or switch an LLM provider or region (LiteLLM config or UI) | `EGRESS_PROXY_LLM_ALLOW` / `egressProxy.allow.llm` | `api.openai.com`, `bedrock-runtime.us-west-2.amazonaws.com` |
| Set the deployment's [alert destinations](alerting.md#enabling-alerting) (Settings > Alerts) or enable a [project alert provider](alerting.md#examples-for-supported-providers) | `EGRESS_PROXY_ALERTING_ALLOW` / `egressProxy.allow.alerting` | `hooks.slack.com,discord.com` |
| Turn on Titus secret validation (`ENABLE_VALIDATION=true`) | `EGRESS_PROXY_TITUS_ALLOW` / `egressProxy.allow.titus` | `api.github.com,slack.com` |
| Enable or add a symbol store (Settings page, `SYMBOL_STORES` or `[symbols]`) | `EGRESS_PROXY_SYMBOLS_ALLOW` / `egressProxy.allow.symbols` | `symbols.corp.example` plus any host it redirects downloads to |
| Turn on single sign-on or change its provider (`OIDC_ISSUER_URL` or `[sso]`) | `EGRESS_PROXY_SSO_ALLOW` / `egressProxy.allow.sso` | `login.microsoftonline.com` |
| Add a connector (Settings > Connectors) | `EGRESS_PROXY_CONNECTORS_ALLOW` / `egressProxy.allow.connectors` | `mcp.example.com,auth.example.com` |
| Use a destination port other than 443 or 80 | `EGRESS_PROXY_ALLOWED_PORTS` / `egressProxy.allowedPorts` | `443,8443` |
| Use an external object store whose nodes or ports differ from `S3_ENDPOINT` (e.g. it redirects to other nodes) | `EGRESS_PROXY_STORAGE_ALLOW` and `EGRESS_PROXY_STORAGE_PORTS` / `egressProxy.allow.storage` and `egressProxy.storagePorts` | `minio1.corp.example,minio2.corp.example` and `9000` |

An upstream LiteLLM that the bundled one chains to ([docs/agents.md](agents.md#chaining-to-another-litellm)) is an LLM
destination like any other: put its host in the `llm` list, and if it is not on port 443 or 80 add its port to
`[egress] ports`. That list applies to every role (storage excepted), not only `llm`.

Then restart Nemesis (`nemesis start`, `tools/nemesis-ctl.sh start ...` or `helm upgrade`) so the proxy picks up the
new list. To find
a missing host, see [Seeing what was blocked](#seeing-what-was-blocked).

### Allowing destinations

With `nemesis start`, set the lists in `nemesis.toml` (`nemesis config init` writes one with every default, then
`nemesis config show` to check):

```toml
[egress]
llm = ["bedrock-runtime.us-east-1.amazonaws.com"]
alerting = ["hooks.slack.com"]
ports = [443]   # for every role but storage (default 443 and 80)
```

With `tools/nemesis-ctl.sh`, set the role's `EGRESS_PROXY_<ROLE>_ALLOW` in `.env`, then start Nemesis again:

```bash
EGRESS_PROXY_LLM_ALLOW="bedrock-runtime.us-east-1.amazonaws.com,api.openai.com"
EGRESS_PROXY_ALERTING_ALLOW="hooks.slack.com,discord.com"
```

Each entry is an exact host (`api.openai.com`), a domain and its subdomains (`*.openai.azure.com`), a regex over
host names (`~^cdn[0-9]+\.example\.com$`: anchored with `^` and `$`, no commas, quotes or spaces; in compose files
write `$` as `$$`, in `.env` single-quote the value) or `*` (any public host). Prefer exact hosts: a wildcard also lets the role look up any name under
that domain, and a regex only allows what it matches, so keep it as narrow as the names you need.

The CLI reads only `nemesis.toml` (`.env`'s lists don't apply to it), and `tools/nemesis-ctl.sh` only `.env`. A variable
set in your shell overrides either. Both start from the same defaults: nothing for LiteLLM, Apprise and Titus, and
Microsoft's symbol store and the Azure blob shards it redirects downloads to for symbols.

Things to know:

- LiteLLM stays unhealthy (and the agents wait for it) until its provider's host is allowed. The default model needs
  `bedrock-runtime.us-east-1.amazonaws.com`.
- Nemesis doesn't derive the lists from the LiteLLM models or the alert destinations: add each host yourself.
- Alert provider hosts: Slack `hooks.slack.com` (OAuth tokens: `slack.com`), Discord `discord.com`, Telegram
  `api.telegram.org` ([all of them](alerting.md#examples-for-supported-providers)); self-hosted services: their host name.
- Email alerts (`mailto://`, SMTP) don't work: SMTP can't go through an HTTP proxy.

### Seeing what was blocked

The proxy logs every request (role, destination, result). A blocked destination looks like this:

```bash
docker compose logs egress-proxy | grep "forbidden by rule"
# ... upstream: api.openai.com:443, user: llm, ... forbidden by rule: target dest denied
```

## Limits

- The proxy doesn't decrypt TLS, so it can't check the TLS server name. A client could connect to an allowed host and
  ask a CDN behind it for another site (domain fronting).
- Model servers on your LAN or on the host can't be reached: private addresses are always refused (except an external
  object store, through the `storage` role's listener). The same goes for a single sign-on provider at a private
  address, and for a connector at one: see the `sso` and `connectors` roles above.
- Titus can't validate credentials over protocols other than HTTP(S) (database or SSH logins, for example).
- Secret validation also needs the project's **Secret validation** switch (off in new projects): Titus validates the
  secrets of a file only when the message file-enrichment sends it says the project allows it
  ([Data Lifecycle](data_lifecycle.md#what-leaves-nemesis)). The proxy logs each connection's destination host, and
  a validated secret's host can come from the scanned file.
- Development files (`compose.override.yaml`, `docker-compose.debug.yml`) publish ports, so the services they publish
  also join a routed `dev-host` network. Don't use them in production.

## Kubernetes (Helm)

The chart deploys the same proxy. What differs:

- **NetworkPolicies** allow each connection by port and direction (`networkPolicies` in `values.yaml`). Only the egress
  proxy may reach the internet.
- **DNS**: every pod but the proxy uses an internal resolver that answers only cluster names, so pods can't tunnel
  data out through DNS (`internalDns`; see [Internal DNS Resolver](kubernetes.md#internal-dns-resolver)).
- **Allowlists and passwords**: set `egressProxy.allow.<role>` and `egressProxy.allowedPorts`. Passwords are
  generated into the `nemesis-egress-proxy` Secret, or set them under `credentials.egressProxy`.

```yaml
egressProxy:
  allow:
    llm: "api.openai.com"
    alerting: "hooks.slack.com"
```

`egressProxy.enabled: false` removes the proxy and lets its former clients reach the internet directly.

### AWS IAM roles and RDS (EKS)

With `storage.s3.auth: iam` or `postgres.mode: rds` ([EKS](eks.md#optional-aws-managed-services)) the pods that assume
an IAM role get their credentials from STS, and the database's clients reach RDS, both inside the VPC and both
narrowly:

- **DNS**: the internal resolver forwards exactly two names to the VPC resolver (`internalDns.upstreamServers`): the
  regional STS endpoint (`sts.<region>.amazonaws.com`, which the STS interface endpoint's private DNS answers) and the
  database's endpoint (`postgres.rds.host`). Every other external name is still refused.
- **NetworkPolicies**: the pods with a role may reach the STS endpoint's addresses (`aws.stsEndpointCidrs`) on 443;
  the database's clients (the services that log in to it and their Dapr sidecars, Hasura, LiteLLM, Phoenix and the
  `db-init` Job) may reach the database's subnets (`postgres.rds.cidrs`) on its port. titus-scanner and dotnet-service
  never log in to the database (their sidecars don't load the state store) and don't reach it. Nothing broader is
  opened.
- **IAM**: each pod's role may log in (`rds-db:connect`) only as its own database user ([Database roles](database_roles.md)),
  plus `nemesis_api` for web-api and agents and `nemesis_dapr` for the pods whose sidecar loads the state store. Only
  `db-init`'s role may log in as the master user; none as the owner, `nemesis`.
- **Proxy**: `NO_PROXY` adds the STS endpoint, so a service with `HTTPS_PROXY` (alerting, LiteLLM) gets its credentials
  directly. S3 still goes through the `storage` role.
- **TLS**: the database requires TLS (`rds.force_ssl`) and every client verifies its certificate against the RDS
  bundle (`sslmode=verify-full`).

## How it works

- The proxy is [VEY](https://github.com/VEY-OSS/vey) `vey-proxy` (`CONNECT` for HTTPS, no TLS interception), configured
  from the environment by `infra/egress-proxy/entrypoint.sh`. It runs as `nobody` with a read-only filesystem.
- LiteLLM and alerting get `HTTPS_PROXY`/`HTTP_PROXY`; `NO_PROXY` keeps loopback and every Nemesis service off
  the proxy. Titus sets the proxy variables itself, only while validation is on.
- Docker's DNS doesn't forward external names for containers on internal networks only. The proxy resolves only
  allowed destinations.
- Dapr's default name resolution (mDNS) doesn't work on internal networks, so the Dapr configurations resolve app IDs
  through Docker DNS (`<app-id>:50050`).
- SeaweedFS's S3 and metrics listeners bind every address and the Scheduler advertises its service name, so both keep
  working if more networks are added.
