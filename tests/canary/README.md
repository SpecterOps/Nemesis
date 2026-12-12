# Log canary

Checks the rule of [docs/data_lifecycle.md](../../docs/data_lifecycle.md#logs-and-traces) end to end: logs, traces and
the LLM services' databases hold ids, never file names, paths, host or user names, project names, file content or
secrets.

`test_canary.py` creates a project whose **name is a marker**, then uploads files whose **names, paths, source host,
user directory, content and an embedded GitHub-shaped secret** are markers too, several of them built to fail (a
broken zip, PDF, docx, KeePass database, PE and Chrome `Login Data`). It also sends requests that fail with the
markers in them (an old `?name=` download, the project's name where its id belongs: in the path, in
`X-Nemesis-Project` and in the upload metadata's `project_id`, a lookup of the project by name, bad upload metadata). With `NEMESIS_CANARY_LLM=1` it runs the text summarizer and asks the chatbot about the markers. It waits for
the workflows, lets logs and spans settle, then searches for every marker in:

| Where | When |
| --- | --- |
| the logs of every container of the Compose project (`docker logs --since`) | always (or every pod, see below) |
| Loki (`{service_name=~".+"} \|= "<marker>"`) | `NEMESIS_CANARY_LOKI_URL` set |
| Tempo (every trace in the run's time window) | `NEMESIS_CANARY_TEMPO_URL` set |
| the `litellm` and `phoenix` databases (every row of every table) | `NEMESIS_CANARY_POSTGRES_DSN` set |

Any hit fails the test, naming where it was found with the text around it. The project's data is expunged at the end.
The markers are expected in Nemesis's own database and object store (that is the data itself): those aren't searched.

## Running

The canary uses the smoke suite's client and settings ([../smoke/README.md](../smoke/README.md)): an Admin API token
not limited to projects, and the same Python environment.

```bash
PY=libs/file_enrichment_modules/.venv/bin/python
# Loki, Tempo and PostgreSQL are on the internal Docker network: reach them by their bridge addresses
ip() { docker inspect -f '{{(index .NetworkSettings.Networks "nemesis_internal").IPAddress}}' "$1"; }

NEMESIS_CANARY=1 \
NEMESIS_SMOKE_URL=https://localhost:7443 NEMESIS_SMOKE_VERIFY_TLS=0 NEMESIS_API_TOKEN='nem_...' \
NEMESIS_CANARY_LOKI_URL=http://$(ip nemesis-loki-1):3100 \
NEMESIS_CANARY_TEMPO_URL=http://$(ip nemesis-tempo-1):3200 \
NEMESIS_CANARY_POSTGRES_DSN="postgresql://<POSTGRES_USER>:<POSTGRES_PASSWORD>@$(ip nemesis-postgres-1):5432/postgres" \
NEMESIS_CANARY_LLM=1 \
$PY -m pytest tests/canary -v
```

Start the stack with `--monitoring` for Loki and Tempo and with `--llm` for the LLM part. Without them, leave the
corresponding variables unset: the container logs are always searched.

The offline checks of the canary itself (markers, files, the search) run without a stack:
`$PY -m pytest tests/canary`.

### Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `NEMESIS_CANARY` | (unset: skipped) | `1` to run |
| `NEMESIS_SMOKE_URL`, `NEMESIS_API_TOKEN`, `NEMESIS_SMOKE_VERIFY_TLS`, `NEMESIS_SMOKE_TIMEOUT` | see the smoke suite | How to reach Nemesis |
| `NEMESIS_CANARY_COMPOSE_PROJECT` | `nemesis` | Compose project whose containers' logs are searched |
| `NEMESIS_CANARY_KUBE_NAMESPACE` | (unset) | Search every pod's logs in this namespace (`kubectl logs`) instead of Docker's |
| `NEMESIS_CANARY_LOKI_URL` | (unset) | Loki's HTTP API, e.g. `http://<loki>:3100` |
| `NEMESIS_CANARY_TEMPO_URL` | (unset) | Tempo's HTTP API, e.g. `http://<tempo>:3200` |
| `NEMESIS_CANARY_POSTGRES_DSN` | (unset) | A database owner's connection to the PostgreSQL server; the `litellm` and `phoenix` databases are searched |
| `NEMESIS_CANARY_LLM` | `0` | `1`: switch the AI assistants on in the canary project, run the summarizer and the chatbot |
| `NEMESIS_CANARY_OUTBOUND` | `0` | `1`: switch alerts, secret validation and connectors on in the canary project. **The markers then leave Nemesis** through the configured alert channels and validation APIs; use only with test channels |
| `NEMESIS_CANARY_SETTLE` | `45` | Seconds to wait after processing before searching (log shipping, span batches) |
| `NEMESIS_CANARY_WAIT_EXPUNGE` | `0` | Seconds to wait after the expunge request before searching again, to cover housekeeping's expunge (its run interval plus a few minutes) |

## Reading a failure

Run the canary against a stack at its default log levels: debug logging is for development only and may show
sensitive data, so a marker in a debug line is not a failure of the rule.

Each hit says which marker (`file name`, `path`, `secret`, ...) was found where, with 80 characters on either side.
Find the log call or span attribute that wrote it, make it log the object or project id instead, and add a case to
`libs/common/tests/test_log_call_sites.py` if the static check could have caught it. Text that a third-party
component writes (a library's error message, a sidecar's log) is a known limit (docs/data_lifecycle.md): decide
whether to quiet that component's log level or document the exception.
