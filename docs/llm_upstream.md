# Using Another LiteLLM as the Model Provider

Nemesis's agents and chatbot can get their models from a LiteLLM gateway that someone else runs (your organisation's, say) without Nemesis ever holding your cloud-provider credentials. This page is the full setup, how to check that it works, what goes wrong, and how to keep the gateway's address and key out of git. The shorter reference is in [Agents](agents.md#chaining-to-another-litellm).

All hostnames and keys below are placeholders: `https://litellm.example.com:8443` and `sk-...`. Never paste a real one into a file that git tracks (see [Keeping the URL and key out of git](#keeping-the-url-and-key-out-of-git)).

## What chaining means

The agents and the chatbot always ask the bundled LiteLLM (the `litellm` service that `--llm` starts) for a model named `default`. **Chaining** configures the bundled LiteLLM to serve `default` from the upstream gateway, as an OpenAI-compatible provider:

```
agents / chatbot  ->  bundled LiteLLM  ->  egress proxy  ->  upstream LiteLLM  ->  the model
   (per-agent keys)     ("default")         (allowlist)
```

Consequences:

- The agents need no route out. They stay on Nemesis's internal network; only the bundled LiteLLM, through the [egress proxy](network.md#the-egress-proxy), reaches the upstream.
- Per-agent keys and budgets keep working, because the bundled LiteLLM still issues each agent's key and records the spend. The upstream sees one key, the one you give Nemesis.
- Only the bundled LiteLLM gets the upstream's address and key. No other service does.

The alternative, documented in [A LiteLLM you don't run](agents.md#a-litellm-you-dont-run), points the agents straight at the remote gateway (`LITELLM_API_URL` plus `LITELLM_API_KEY`, `single` key mode). Then the agents themselves need a route to it (with Docker Compose there is none yet), one key serves every agent, and Nemesis keeps each agent's budget from its own bookkeeping instead of LiteLLM's. Use it only when the agents can reach the gateway directly and you want no LiteLLM of your own. **Chaining is the recommended setup.**

## Setup

### 1. The model list

Copy the example to a file git ignores and edit it:

```bash
cp infra/litellm/config.upstream.example.yml infra/litellm/config.local.yml
```

Set the model to `openai/` plus the model's name on the upstream:

```yaml
model_list:
  - model_name: default
    litellm_params:
      model: openai/your-upstream-model
      api_base: os.environ/UPSTREAM_LITELLM_API_BASE
      api_key: os.environ/UPSTREAM_LITELLM_API_KEY
```

`openai/` is LiteLLM's provider tag for any OpenAI-compatible endpoint. What follows it is the model's ID on the upstream, exactly as the upstream's `/v1/models` lists it. Leave `api_base` and `api_key` as they are: they read the values from the environment, so the file holds no address or key.

### 2. Settings

Put the settings in `nemesis.toml` (used by the `nemesis` CLI). Both `nemesis.toml` and `.env` are git-ignored.

```toml
[llm]
litellm_config = "./infra/litellm/config.local.yml"             # LITELLM_CONFIG_FILE
upstream_litellm_api_base = "https://litellm.example.com:8443/v1"   # UPSTREAM_LITELLM_API_BASE, includes /v1

[secrets]
upstream_litellm_api_key = "sk-..."                             # UPSTREAM_LITELLM_API_KEY

[egress]
llm = ["litellm.example.com"]
ports = [443, 80, 8443]                                         # only if the upstream isn't on 443 or 80
```

Points that cost time before:

- `upstream_litellm_api_base` **includes `/v1`**. Without it LiteLLM calls the wrong path.
- `[egress] llm` is the host only, no scheme, port or path. LiteLLM reaches the upstream only through the egress proxy, which allows nothing for it by default.
- `[egress] ports` lists the destination ports the proxy allows (default 443 and 80). A port such as 8443 must be added, and the list **applies to every egress role** (alerting, symbols and so on), each still limited to its own hosts. Keep the 443 and 80 you still need.
- A `nemesis.toml` created before these settings existed may have no `[llm]` or `[egress]` table. Add the table, and never repeat a table or a key: TOML refuses the file. `nemesis config show` prints what is in effect.
- With `tools/nemesis-ctl.sh`, the same settings are in `.env`:

  ```bash
  LITELLM_CONFIG_FILE="./infra/litellm/config.local.yml"
  UPSTREAM_LITELLM_API_BASE="https://litellm.example.com:8443/v1"
  UPSTREAM_LITELLM_API_KEY="sk-..."
  EGRESS_PROXY_LLM_ALLOW="litellm.example.com"
  EGRESS_PROXY_ALLOWED_PORTS="443,80,8443"
  ```

An upstream at a private address is refused like any private destination: the proxy never reaches private ranges.

### 3. Prices

LiteLLM prices a call from its built-in cost map. The upstream's own name for a model is not in it, so LiteLLM records every call as **$0** and no budget ever trips. Take the model's prices from the upstream (its `/model/info`, which a normal key can read) and put them in `model_info`, in USD per token:

```yaml
    model_info:
      input_cost_per_token: 0.000003
      output_cost_per_token: 0.000015
```

```bash
curl -s -H "Authorization: Bearer sk-..." https://litellm.example.com:8443/model/info
```

Look for your model's `input_cost_per_token` and `output_cost_per_token`.

### 4. Start

Start with `--llm` (`nemesis start --llm`, or `./tools/nemesis-ctl.sh start prod --llm`). The CLI refuses to start, naming the file, if `litellm_config` points at one that doesn't exist.

## Checking that it works

**The upstream, from the host.** Before blaming Nemesis, call the upstream directly:

```bash
curl -s -H "Authorization: Bearer sk-..." https://litellm.example.com:8443/v1/models

curl -s https://litellm.example.com:8443/v1/chat/completions \
  -H "Authorization: Bearer sk-..." -H "Content-Type: application/json" \
  -d '{"model": "your-upstream-model", "messages": [{"role": "user", "content": "Say ok"}], "max_tokens": 5}'
```

Keep the key out of your shell history and out of anything you paste (`HISTCONTROL=ignorespace` and a leading space, or read it from a file).

**The bundled LiteLLM's health.** LiteLLM's health check makes a real call to `default` every 30 seconds, and the agents don't start until it is healthy. This command, run by you on the Docker host, prints the healthy and unhealthy counts and each unhealthy model's error. The master key is read inside the container, so it never appears in the command:

```bash
docker exec nemesis-litellm-1 sh -c 'python3 -c "import os,json,urllib.request as u; r=u.urlopen(u.Request(\"http://localhost:4000/health\",headers={\"x-litellm-api-key\":\"Bearer \"+os.environ[\"LITELLM_MASTER_KEY\"]})); d=json.load(r); print(d[\"healthy_count\"],\"healthy\",d[\"unhealthy_count\"],\"unhealthy\"); [print(e.get(\"model\"),\"->\",str(e.get(\"error\"))[:300]) for e in d.get(\"unhealthy_endpoints\",[])]"'
```

`docker compose ps` shows the container's actual name if yours differs. **Do not paste an `sk-` string into a chat, a ticket or a file** while debugging: the output above has none, and the error text rarely does either, but check before you share it.

**The egress proxy.** Watch whether the connections to the upstream are allowed and complete:

```bash
docker compose logs egress-proxy | grep litellm.example.com
```

A line ending `forbidden by rule` is a refusal (see below). A connection that carries only a few KB and is closed by the client points at TLS verification (below).

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| LiteLLM unhealthy with "Connection error"; the egress log shows short connections (a few KB) closed by the client | TLS verification fails inside the container, often because the upstream serves only its leaf certificate without the intermediate. macOS, and curl on a Mac, often hide this by fetching the missing certificate; Python in a container doesn't | [Diagnose](#tls-verification-fails), then serve the full chain on the upstream. Stopgap: `ssl_verify: false` |
| The egress proxy refuses the connection (`forbidden by rule`) | The host is not in `[egress] llm`, the port is not in `[egress] ports`, or the host resolves to a private address (the proxy never reaches private ranges) | Add the host or port and start again; a private upstream needs a public address or a route Nemesis does not provide |
| Agent runs fail with a `model` error (400); the run's error carries LiteLLM's message | A parameter the model refuses: current Claude models accept only their default temperature. The built-in agents send none, but a UI-defined agent that sets `temperature` fails on such models. Otherwise a wrong model name after `openai/`, or an `upstream_litellm_api_base` without `/v1` | Remove `temperature` from the agent; correct the name against `/v1/models`; add `/v1` |
| 401 or 403 from the upstream | A wrong key, or a key not allowed that model | Test the key with the `curl` above; ask the upstream's admin to allow the model for it |
| Spend shows $0 | `model_info` prices are missing | [Add them](#3-prices) and start again |
| The agents stay in "Created" | LiteLLM wasn't healthy when `start` ran | Fix LiteLLM (health command above), then run `start` again |

### TLS verification fails

From the host, look at what the upstream sends:

```bash
openssl s_client -connect litellm.example.com:8443 -servername litellm.example.com -showcerts </dev/null
```

`Verify return code: 21 (unable to verify the first certificate)` means the chain is incomplete. A second check is a `urlopen` of the upstream's `/v1/models` from a throwaway Python container, which verifies like LiteLLM does.

**The fix** is to serve the full chain (leaf plus intermediates) on the upstream. That is the preferred one: nothing in Nemesis changes.

**A stopgap**, until the upstream is fixed, turns verification off. Under that model's `litellm_params` in `config.local.yml`:

```yaml
      ssl_verify: false
```

or, for every upstream the bundled LiteLLM calls, in the file's top level:

```yaml
litellm_settings:
  ssl_verify: false
```

**The risk:** the upstream key is sent without checking who receives it, so anyone able to intercept the connection can read it. Never put this in the tracked example (`config.upstream.example.yml`), and remove it once the upstream serves its chain.

## Keeping the URL and key out of git

A gateway's address and key must never reach the repository's history. Several layers help, and none is complete alone.

- **Where each value lives.** `nemesis.toml` and `.env` are git-ignored and hold the address and key. `infra/litellm/config.local.yml` is git-ignored too, and holds only `os.environ/` references. Only placeholders (`example.com`, `sk-...`) belong in tracked files, documentation included.
- **The key pattern hook.** The pre-commit hook refuses an added line that looks like an OpenAI or LiteLLM key (`sk-` followed by 20 or more letters, digits, `_` or `-`) or an AWS credential, for Bedrock: an access key id (`AKIA`/`ASIA` and 16 capitals or digits), a secret access key or session token on a line that names it, or an Amazon Bedrock API key (`ABSK...`, `bedrock-api-key-...`). Placeholders such as `sk-...`, AWS's documentation examples (`...EXAMPLE`) and `XXXX` pass. `tools/check-secret-patterns.sh --tree` checks every tracked file.
- **The local denylist.** The pattern hook cannot know your hostname. Put it, and the key, in `.git/info/secret-denylist`, one string per line (`#` starts a comment):

  ```bash
  touch "$(git rev-parse --git-path info/secret-denylist)"
  chmod 600 "$(git rev-parse --git-path info/secret-denylist)"
  # then add litellm.example.com (your real host) and, if you like, the key, one per line
  ```

  The file lives inside `.git`, so it can never be committed. The pre-commit hook checks the staged lines and the pre-push hook every commit being pushed; they print the file and line (or the commit), never the string. Without the file the check passes.
- **A scan of history.** `tools/check-secret-denylist.sh --history` scans every commit of every ref against the denylist, and reports commit ids.
- **Install the hooks.** `uvx prek install` once per clone installs both stages (`tools/install_dev_env.sh` does it too).

The limits, plainly:

- `git commit --no-verify` and `git push --no-verify` skip the hooks.
- The hooks run per clone. A fresh clone has none until `uvx prek install`, and a denylist you didn't create there.
- CI cannot know your denylist, since it is a private file, so it checks the key pattern only.
- If the key was ever committed, pushed, pasted into a chat or a log, **rotate it** at the upstream: removing it from the history does not undo the exposure.

## Kubernetes

The Helm chart supports half of this today:

- `credentials.upstreamLitellmApiKey` puts the key in the `nemesis-secrets` Secret as `UPSTREAM_LITELLM_API_KEY`.
- `llm.litellm.env.upstreamLitellmApiBase` sets `UPSTREAM_LITELLM_API_BASE` on the LiteLLM pod, and only that pod.
- `egressProxy.allow.llm` and `egressProxy.allowedPorts` are the equivalents of `[egress] llm` and `ports` ([Kubernetes](kubernetes.md)).

What is **not** wired in: the model list. It is inline in `k8s/helm/nemesis/templates/llm/litellm.yaml` (the `litellm-config` ConfigMap) and serves a Bedrock model as `default`. There is no value to point it at another file, so setting the two values above changes nothing by itself. To chain on Kubernetes, change that ConfigMap's `default` entry to the `openai/` form shown above (with its `model_info` prices), keeping the `os.environ/` references, and deploy from your edited chart. The chart sets `STORE_MODEL_IN_DB`, so a model added in LiteLLM's web interface (Help menu) that uses `os.environ/UPSTREAM_LITELLM_API_BASE` and `os.environ/UPSTREAM_LITELLM_API_KEY` is another route, but a second model named `default` next to the Bedrock one shares its traffic rather than replacing it. Neither route has been tested here.
