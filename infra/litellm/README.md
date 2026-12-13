# LiteLLM configuration

The `litellm` service (started with `--llm`) reads one model list, mounted at `/app/config.yml`. The agents and the chatbot always ask it for a model named `default`.

| File | What it is |
|------|------------|
| `config.yml` | The default list: `default` is a Bedrock model, with AWS credentials from `[secrets]` (`.env`). Tracked. |
| `config.upstream.example.yml` | An example list that chains to another LiteLLM gateway (an OpenAI-compatible endpoint). Tracked, placeholders only. |
| `config.local.yml` | Your own copy of the example. **Git-ignored; create it yourself.** It holds only `os.environ/` references to the upstream's address and key, never the values. |

The `[llm] litellm_config` setting in `nemesis.toml` (`LITELLM_CONFIG_FILE` in `.env`) chooses the file; the default is `./infra/litellm/config.yml`. Start fails, naming the file, if it doesn't exist.

To chain to another LiteLLM:

```bash
cp infra/litellm/config.upstream.example.yml infra/litellm/config.local.yml
# edit it: model: openai/<the model's name on the upstream>, and its prices under model_info
```

```toml
[llm]
litellm_config = "./infra/litellm/config.local.yml"
upstream_litellm_api_base = "https://litellm.example.com:8443/v1"

[secrets]
upstream_litellm_api_key = "sk-..."

[egress]
llm = ["litellm.example.com"]
ports = [443, 80, 8443]
```

Then start with `--llm`. These are placeholders: keep the real address and key in `nemesis.toml` or `.env` only, never in a tracked file.

The full guide (the settings, prices, verifying it, troubleshooting, keeping the URL and key out of git, Kubernetes) is [docs/llm_upstream.md](../../docs/llm_upstream.md).
