# Network Isolation and the Egress Proxy

Nemesis opens attacker-supplied files, so its containers are kept apart from each other and from the internet as far
as each one's job allows. Two things do this:

- **Separate networks** (Docker Compose) or **NetworkPolicies** (Kubernetes): each container can reach only the
  services it talks to.
- **One way out**: nothing reaches the internet directly. The few services that need it (LiteLLM's model providers,
  Apprise notifications, Titus secret validation, `pip` in Jupyter) go through the **egress proxy**, which
  authenticates each of them and allows only the destinations configured for it.

## Docker Compose networks

Only `ingress` and `egress` are routed off the host. The others are Docker `internal` networks: no gateway, no
external DNS, and no published ports.

| Network | Internal | Purpose |
|---------|----------|---------|
| `ingress` | no | Traefik's published port (Docker publishes ports only from a non-internal network) |
| `edge` | yes | Traefik and the services it routes to |
| `backend` | yes | The application services and their Dapr sidecars, data stores, Scheduler, monitoring |
| `workers` | yes | The parsers nothing invokes directly (dotnet-service, titus-scanner, document-conversion) and only the data stores they use |
| `render-web`, `render-fe`, `render-dc`, `render-agents` | yes | Gotenberg (renders attacker-influenced documents) and one of its callers: web-api, file-enrichment (and its replicas), document-conversion, agents |
| `render-metrics` | yes | Gotenberg and Prometheus (which scrapes it) |
| `llm` | yes | LiteLLM, Phoenix and their client (agents) |
| `proxy` | yes | The egress proxy and the containers allowed to use it |
| `egress` | no | The egress proxy's route to the internet |

| Service | Networks |
|---------|----------|
| traefik | ingress, edge |
| frontend | edge |
| web-api | edge, backend, render-web |
| hasura, grafana, jaeger | edge, backend |
| rabbitmq | edge, backend, workers |
| prometheus | edge, backend, render-metrics |
| jupyter | edge, proxy |
| agents | edge, backend, llm, render-agents |
| litellm | edge, backend, llm, proxy |
| phoenix | edge, backend, llm |
| file-enrichment (and its replicas) | backend, render-fe |
| document-conversion | workers, render-dc |
| titus-scanner | workers, proxy (secret validation only) |
| dotnet-service | workers |
| alerting | backend, proxy |
| housekeeping | backend |
| postgres, seaweedfs, scheduler, otel-collector | backend, workers |
| seaweedfs-init | backend |
| loki, alloy, node-exporter, cadvisor, postgres-exporter | backend |
| gotenberg | render-web, render-fe, render-dc, render-agents, render-metrics |
| egress-proxy | proxy, egress |
| scheduler-init | none |

Each Dapr sidecar (`<app>-dapr`) shares its app's network namespace, so it is on the app's networks. The parsers
(file-enrichment, document-conversion, titus-scanner, dotnet-service) have no route to the internet, and Gotenberg can
reach only its callers, each over its own network.

### The `workers` network

dotnet-service, titus-scanner and document-conversion open attacker-supplied files and only consume pub/sub messages:
no other service invokes them (Dapr service invocation or HTTP). They are not on `backend`, so a compromised parser
cannot reach web-api, file-enrichment, alerting, housekeeping, agents, Hasura, Jaeger, Grafana, Prometheus, Loki or
the other apps' Dapr sidecars. `workers` holds only what they and their sidecars use:

| Member | Used for |
|--------|----------|
| rabbitmq | Dapr pub/sub (the `dotnet`, `titus`, `files` and `document-conversion` components) |
| postgres | document-conversion's database connection and its sidecar's state store (workflows) |
| seaweedfs | S3 (the files) |
| scheduler | document-conversion's sidecar (workflows, actors, jobs) |
| otel-collector | traces from the sidecars and document-conversion (`--monitoring`) |

document-conversion also calls Gotenberg, over its own `render-dc`. file-enrichment stays on `backend`: web-api
invokes it through Dapr.

Prometheus is not on `workers`: the OTel collector scrapes these three sidecars' metrics (`<app>:9090`) and serves them
on `otel-collector:8889`, which Prometheus scrapes (`workers-metrics`, keeping their `dapr-sidecars` job and
`<app>:9090` instance labels).

Limits: Docker networks don't filter ports. Every port of a member is reachable on `workers`: the SeaweedFS master,
volume and filer/admin ports as well as S3, Postgres (any database, with the credentials the parsers hold), the
RabbitMQ management API, and the Scheduler and collector ports. The parsers also share `workers` with each other.
Likewise Gotenberg can connect to each caller (and to Prometheus over `render-metrics`) on any port, though its
renderers are denied network access (`compose.yaml`). The Helm NetworkPolicies (below) allow each edge per port and
direction instead.

!!! note "Dapr service invocation"
    Dapr's default name resolution (mDNS) does not work on internal networks (they have no multicast route), and it
    would advertise one arbitrary address of a container that is on several networks. The Compose Dapr configurations
    (`infra/dapr/configuration`) therefore resolve an app ID through Docker DNS (`nameformat`, `<app-id>:50050`), and
    every sidecar listens for other sidecars on `--dapr-internal-grpc-port 50050`. Docker DNS answers with the address
    on a network the caller shares with the app.

`compose.override.yaml` (development) and the `docker-compose.debug.yml` files publish ports to the host for
debugging, so the services they publish (Postgres, and SeaweedFS/OTel/a sidecar in the debug files) also join a
non-internal `dev-host` network. Production has no such network.

## The egress proxy

The `egress-proxy` service runs [VEY](https://github.com/VEY-OSS/vey) `vey-proxy` (the successor of ByteDance's
g3proxy) as an HTTP forward proxy: `CONNECT` for HTTPS and plain HTTP forwarding. It does **not** intercept TLS.
`infra/egress-proxy/entrypoint.sh` renders its configuration from the environment at start.

- **One user per client role**, each with its own password (basic proxy authentication). Requests without valid
  credentials get `407`.
- **Per-role destination allowlists**. A destination that is not listed gets `403`.
- **Private destinations are always refused**: whatever a role's allowlist says, a connection whose resolved address
  is in a private (10/8, 172.16/12, 192.168/16), loopback, link-local (169.254/16, including cloud metadata at
  169.254.169.254), CGNAT (100.64/10), multicast, reserved or IPv6 ULA/link-local range is refused (`403`, "target
  ip blocked"). This covers the Nemesis services themselves, the LAN, and host names that resolve to such addresses.
- **Ports**: 443 and 80 only (`EGRESS_PROXY_ALLOWED_PORTS`).
- **Logs**: every request is logged to stdout (shipped to Loki with `--monitoring`): the user, the requested
  host:port, the address connected to, bytes in each direction, duration and the result (`reason`, e.g.
  `ForbiddenByRule`). Passwords and request headers are not logged; for plain-HTTP requests the URI is.
- Runs as `nobody` with a read-only root filesystem, no capabilities and a 128 MB memory limit.

| Role | Used by | Default allowlist |
|------|---------|-------------------|
| `llm` | LiteLLM (model providers) | nothing |
| `alerting` | alerting (Apprise notifications) | nothing |
| `titus` | titus-scanner secret validation (only while `ENABLE_VALIDATION=true`) | nothing |
| `jupyter` | Jupyter (`pip`) | `pypi.org`, `files.pythonhosted.org` |

The passwords (`EGRESS_PROXY_LLM_PASSWORD`, `EGRESS_PROXY_ALERTING_PASSWORD`, `EGRESS_PROXY_TITUS_PASSWORD`,
`EGRESS_PROXY_JUPYTER_PASSWORD`) are generated in `.env` by `tools/nemesis-ctl.sh` (or `nemesis start`) like the other
secrets. The clients get them in their `HTTPS_PROXY`/`HTTP_PROXY` URLs; `NO_PROXY` keeps loopback (each app's Dapr
sidecar) and every Nemesis service off the proxy. Only LiteLLM, alerting and Jupyter have proxy variables; Titus gets
`VALIDATION_PROXY_URL` and sets the proxy variables itself only when validation is on. No Dapr sidecar has any.

### Allowing destinations

Set the role's `EGRESS_PROXY_<ROLE>_ALLOW` in `.env` to a comma-separated list, then restart Nemesis
(`tools/nemesis-ctl.sh start ...`; the proxy is recreated with the new list):

- `api.openai.com`: exactly this host
- `*.openai.azure.com`: `openai.azure.com` and every subdomain of it
- `*`: any public destination (private addresses stay refused)
- empty: nothing

```bash
# LiteLLM with OpenAI, Anthropic and Azure OpenAI
EGRESS_PROXY_LLM_ALLOW="api.openai.com,api.anthropic.com,*.openai.azure.com"
# The default model in infra/litellm/config.yml (Bedrock in us-east-1)
EGRESS_PROXY_LLM_ALLOW="bedrock-runtime.us-east-1.amazonaws.com"

# Apprise: Slack webhooks and Discord
EGRESS_PROXY_ALERTING_ALLOW="hooks.slack.com,discord.com"
```

With the `nemesis` CLI (`nemesis start`), the lists can live in `nemesis.toml` instead, as TOML lists; create the
file with `nemesis config init` and check the result with `nemesis config show`:

```toml
[egress]
llm = ["bedrock-runtime.us-east-1.amazonaws.com", "api.openai.com"]
alerting = ["hooks.slack.com", "*.webhook.office.com"]
jupyter = ["pypi.org", "files.pythonhosted.org"]
ports = [443]   # destination ports for every role (default 443 and 80)
```

A role in `[egress]` replaces its `.env` value (an empty list allows nothing); a role left out keeps the `.env` value.
An `EGRESS_PROXY_<ROLE>_ALLOW` set in the shell environment overrides both. `tools/nemesis-ctl.sh` does not read
`nemesis.toml`, so starting with the script uses the `.env` values.

Hosts for common Apprise services: Slack webhooks `hooks.slack.com` (bot tokens: `slack.com`), Discord `discord.com`,
Microsoft Teams `*.webhook.office.com` (Workflows/Power Automate URLs: their `*.logic.azure.com` or
`*.powerplatform.com` host), Telegram `api.telegram.org`, Mattermost/Rocket.Chat/`json://`/`form://`: the server's
host name. Apprise services that don't use HTTP(S), such as email (`mailto://`, SMTP), are **not** supported: SMTP does
not go through an HTTP proxy.

The allowlists are not derived from the LiteLLM configuration or `APPRISE_URLS` automatically: models added in the
LiteLLM UI live in its database, and an Apprise URL scheme doesn't name the host it calls. A destination missing from
the list shows up in the proxy's log:

```bash
docker compose logs egress-proxy | grep "forbidden by rule"
# ... upstream: api.openai.com:443, user: llm, ... forbidden by rule: target dest denied
```

LiteLLM's health check calls the configured models, so LiteLLM (and the agents that wait for it) stays unhealthy until
its provider's host is allowed.

### Limitations

- **No SNI check**: the proxy doesn't decrypt TLS, and vey-proxy cannot compare the TLS SNI with the `CONNECT` host
  without intercepting TLS. A client could `CONNECT` to an allowed host and then send another SNI (domain fronting
  through a CDN that serves both); the allowlist limits the IP addresses reached, not the virtual host.
- **Model servers on the LAN or the host** (for example a self-hosted model server on a private address) can't be
  reached: private destinations are refused even when listed.
- **Titus validators that don't use HTTP** (database or SSH logins, for example) can't validate, as the scanner has no
  other route out.

## Kubernetes (Helm)

The chart deploys the same proxy (`templates/infra/egress-proxy.yaml`, configured under `egressProxy` in
`values.yaml`) with its users' passwords in the `nemesis-egress-proxy` Secret (generated on install, kept on upgrade;
set them under `credentials.egressProxy` to choose your own):

```yaml
egressProxy:
  enabled: true
  allowedPorts: [443, 80]
  allow:
    llm: "api.openai.com,api.anthropic.com"
    alerting: "hooks.slack.com"
    titus: "api.github.com,slack.com"   # only used with titusScanner.env.enableValidation: "true"
    jupyter: "pypi.org,files.pythonhosted.org"
```

With `networkPolicies.egress.restrict` (the default), the pods that used to reach the internet directly (alerting,
Jupyter, LiteLLM, Phoenix, agents) may only reach the namespace (the proxy included), DNS and, for Dapr apps, the Dapr
control plane, like the parsers; only the egress proxy may reach the internet, on the allowed ports and never the
private ranges in `egressProxy.blockedCidrs`. Only alerting, titus-scanner, LiteLLM and Jupyter may connect to the
proxy. `egressProxy.enabled: false` removes the proxy and its clients' proxy settings, and leaves those pods' egress
unrestricted.
