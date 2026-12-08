# Nemesis Agents

Nemesis integrates a number of LLM agents as well as some rule-based agents for different actions. These agents are run from the `agents` container and utilize Dapr workflows as well as [Pydantic AI](https://ai.pydantic.dev/) for the core agent execution. LLM powered agents are not enabled by default (see Setup and Configuration below for details).

## Overview

Nemesis currently has the following agents:

| Agent Name               | Runs Automatically | Purpose                                                                                            |
| ------------------------ | ------------------ | -------------------------------------------------------------------------------------------------- |
| `Finding Validator`      | true               | Validates security findings by triaging them as true positives, false positives, or needing review |
| `Credential Analyzer`    | false              | Extracts credentials and passwords from text content using LLM analysis                            |
| `.NET Assembly Analyzer` | false              | Adapted .NET vulnerability analyzer from @Dreadnode.                                               |
| `Text Summarizer`        | false              | Creates concise summaries of text content using LLM analysis                                       |
| `Text Translator`        | false              | Uses an LLM to translate a document to a target language.                                          |
| `Report Generator`       | false              | Uses an LLM to translate a document to a target language.                                          |
| `Chatbot`                | false              | Allows LLM-powered chat over Nemesis data via the "Chatbot" icon on the left nav bar               |

## Setup

In order to enable any LLM-powered agents, you first need to configure one or more models in `./infra/litellm/config.yaml` . You can use any model provider that LiteLLM supports (more details [here](https://docs.litellm.ai/docs/proxy/configs)) - **ensure that at a minimum you have a model called "default"**. In the `agents` section of `./compose.yaml` you can adjust the MAX_BUDGET (default $100) and BUDGET_DURATION (default 30d) enrivonment variables as wanted. Then launch the "llm" profile for Nemesis by supplying `--llm` to the `./tools/nemesis-ctl.sh` script.

Without `--llm` (Helm: `llm.enabled: false`) none of this is deployed, and Nemesis acts as if it didn't exist: the web interface hides the chatbot, the file viewer's summarize, translate and analysis actions, the reports' AI risk assessment, the LLM triage options of the alert settings, the automated triage filter of the findings, and the Agents, Connectors and Connections settings; web-api answers 404 to their routes, and findings alert at once instead of waiting for LLM triage. Nothing calls or waits on the agents service. (`nemesis-ctl` and the chart tell the services with `NEMESIS_LLM=enabled` or `disabled`.)

***Note:*** service keys/tokens/etc. should be configured in `nemesis.toml`'s `[secrets]` table (with the `nemesis` CLI, e.g. `aws_access_key_id` and `aws_secret_access_key` for Bedrock) or your `.env` file (with `tools/nemesis-ctl.sh`), and can be used in `./infra/litellm/config.yaml` as demonstrated in the current config file.

***Note:*** LiteLLM reaches its model providers only through the [egress proxy](network.md#the-egress-proxy), which allows no destination for it by default: add each provider's API host to `nemesis.toml`'s `[egress] llm` list (or `EGRESS_PROXY_LLM_ALLOW` in `.env` with `tools/nemesis-ctl.sh`) (for the default Bedrock model, `bedrock-runtime.us-east-1.amazonaws.com`; for OpenAI, `api.openai.com`). Until then LiteLLM (and the agents, which wait for it) stays unhealthy.

## Agent Settings

Agent settings/prompts can be viewed and modified in the `Settings` tab on the left, in the "Agents Configuration" section. This includes the LLM usage statistics for all LLM usage across Nemesis:

![Nemesis Agents Configuration](./images/nemesis_agents_configuration.png)

You can modify agent system prompts by clicking "Edit", making your changes to the prompt, and clicking "Save":

![Agents Web Interface Prompts](images/nemesis_dashboard_agents_prompt.png)

## Agent Details

### Finding Validator

The `validate` agent uses the configured LLM to triage findings as true_positive, false_positive, or needs_review. This is based off of the finding details and the file path/name. It also will provide a 1-sentence reason for the decision along with a confidence score. Automated triage values are displayed in the main file-listing interface with a small robot icon for agent-powered triage. Mousing over the robot icon will give the explanation and confidence score:

![Nemesis Agents Finding Triage](images/agents_finding_triage.png)

If the finding is true_positive, a 1-sentence risk statement is also generated. Clicking the finding will give more details along with the risk statement if appliable

![True Positive Finding Details](images/agents_true_positive_details.png)

This agent will run/triage all findings that come in except for the following categories: "extracted_hash", "yara_match", "extracted_data".

### Credential Analyzer

The `credential_analyzer` agent is an LLM-powered agent that will examine a text file for any credentials that might be present. It does **not** run automatically, but is triggered manually from a file details interface:

![Agent Credential Extraction](images/agent_credential_extraction.png)

Once processing is complete, a markdown file will appear with any results in the transforms tab:

![Agent Credential Extraction Results](images/agent_credential_extraction_results.png)

### .NET Analyzer

The `dotnet_analyzer` agent is an LLM-powered agent directly adapted from [@Dreadnode](https://x.com/dreadnode)'s [example-agents](https://github.com/dreadnode/example-agents) repo. It will analyze a .NET binary using a number of callable tools, searching for security issues.

It does **not** run automatically, but is triggered manually from a file details interface. A confirmation dialog will confirm running the agent, as it may take a bit of time and tokens.

![.NET Analysis](images/agent_dotnet_analysis.png)

Once processing is complete, a markdown file will appear with any results in the transforms tab under ".NET Assembly Analysis":

![.NET Analysis Results](images/agent_dotnet_analysis_results.png)

### Text Summarizer

The text `summarizer` agent is an LLM-powered agent that will summarize. Like the credential analizer, it does **not** run automatically, but is triggered manually from a file details interface. After processing, it will display the markdown-formatted text summary:

![Agent Text Summarizer](images/agent_text_summarizer.png)

### Text Translator

Almost the same as the text summarizer, the Translator agent can be manually triggered for appropriate documents, but has a target language to translate the entire document to:

![Agent Translate](images/agent_translate_prompt.png)

### Report Generator

The Report Generator agent used in the [Reporting](./reporting.md) interface to synthesize various statistical and finding details for a particular host, or the entire system, into a LLM-driven report.

### Chatbot

The Chatbot agent powers the "Chatbot" icon in the left navigation panel. This allows operators to chat over Nemesis data, powered by a Postgres MCP server and [custom query functions](https://github.com/SpecterOps/Nemesis/blob/main/projects/agents/agents/mcp/tools.yaml).

![Nemesis Chatbot](images/nemesis_chatbot.png)

## The Nemesis Web Interface

### Phoenix LLM Tracing

When the `--llm` flag is passed to `./tools/nemesis-ctl.sh`, [Arize Phoenix](https://github.com/Arize-ai/phoenix) is deployed (available at the /phoenix route) to allow tracking of the inputs/outputs sent to the LLM.

![Arize Phoenix Tracing](images/arize_phoenix_tracing.png)

When Arize Phoenix is deployed, the Nemesis frontend will dynamically display links to the Phoenix interface in the Help menu.

![Nemesis Dynamic Help Menu](images/nemesis_dynamic_help_menu.png)

### LiteLLM Interface

If the lm profile is used and LiteLLM is deployed, the Nemesis frontend will dynamically display links to the LiteLLM in the Help menu as well. Clicking on the link you can log in with `admin` and the LiteLLM master key: `sk-` followed by `LITELLM_ADMIN_PASSWORD` (generated on the first start: `nemesis config show --secrets` prints it, or read it from `.env`), or on Kubernetes `kubectl get secret nemesis-secrets -n <namespace> -o jsonpath='{.data.LITELLM_MASTER_KEY}' | base64 -d`. This interface can give you additional breakdowns for tokens and costs.

The `/llm` route is one of the [operations tools](authentication.md#the-operations-tools): it opens for users with `system:Operate`, and a script proves that with its Nemesis API token in the `Authorization` header. LiteLLM is therefore configured (`litellm_key_header_name` in `infra/litellm/config.yml`) to read its own API keys from the `x-litellm-api-key` header instead. To call the LiteLLM API through Nemesis, send both:

```bash
curl -H "Authorization: Bearer $NEMESIS_API_TOKEN" -H "x-litellm-api-key: Bearer sk-..." https://<nemesis>/llm/models
```

Right after logging in, the LiteLLM UI sends a few requests (`/user/available_users`, `/health/license`, `/api/plugins`) before it switches to that header, so they fail and it may show a "Failed to load users" message. The rest of the UI works normally.


![LiteLLM Main Interface](images/litellm_main_interface.png)
