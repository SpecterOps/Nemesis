# Troubleshooting

Nemesis has a number of services to help with assist with troubleshooting.

**Note** that Grafana + Jaeger tracing are only available if you use the `--monitoring` flag when launching Nemesis!

## Analyze Message Queues

Nemesis uses message queue in its enrichment workflows. To quickly get an overview of the state of the queues, view the "Enrichment Queues" section in Nemesis's dashboard:

![Nemesis Enrichment Queues](images/nemesis-dashboard-queues.png)


  view the You can view the state of all the queues by navigating to the **Help** menu reachable in the bottom left of the Nemesis interface and clicking the `/rabbitmq/` route link will take you to the RabbitMQ interface. After the Nemesis login, log in to the RabbitMQ UI with the RabbitMQ credentials (`RABBITMQ_USER` / `RABBITMQ_PASSWORD`: `nemesis config show --secrets` prints them). This interface can be used to track message counts, delivery rates, etc. Clicking on "Queues and Streams" will allow you to view the state of the queues, including how many items are waiting to be processed (in the "Ready" column) and the rate at which Nemesis processing the queues:

![RabbitMQ Dashboard](images/rabbitmq.png)

If the queues are backed up, you have three options : 

1. Do nothing and just wait until Nemesis completes processing the queues. You can get a rough idea how long it will take to process by looking the `deliver / get` rates in the RabbitMQ interface's "Queues and Streams" page.
2. Monitor Nemesis's performance and adjust its settings to your system and workloads (see [Nemesis Performance Tuning](./performance.md)).
3. Purge the queues to stop processing. You can purge the queue by clicking on the queue name in the RabbitMQ dashboard (e.g. `files-new_file` for newly added files) and clicking the "Purge Queue" button.

### Failed Messages (Dead-Letter Queues)

A message whose handler keeps failing is not redelivered forever. Its Dapr sidecar retries it with exponential backoff (15 retries, about 5 minutes, set in `infra/dapr/components/resiliency.yaml`; `dapr.resiliency` in the Helm chart), then RabbitMQ moves it to that queue's dead-letter queue, named `dlq-<queue>` (for example `dlq-titus-titus_output`). Messages that can never succeed (a deleted file, a malformed event) are dropped at once with a log line instead.

The exception is `files-new_file` (and `files-bulk_enrichment_task`): there, a retry also means "every workflow slot is busy", so those messages are requeued until a slot frees, and only events that can never succeed are dropped.

Dead-lettered messages stay in RabbitMQ. In the RabbitMQ UI, open the `dlq-*` queue and use "Get messages" to see what failed, "Move messages" to send them back to the original queue once the cause is fixed, or "Purge" to discard them.

Prefetch counts are kept close to each consumer's concurrency, and `consumer_timeout` is 1 hour (`infra/rabbitmq/rabbitmq.conf`): a message held unacknowledged longer than that is redelivered, so raise it if single files legitimately take longer (very large Titus scans or .NET decompilations).

## Modules That Time Out

Each enrichment module has a time limit per file (`ENRICHMENT_MODULE_TIMEOUT_SECONDS`, 180 s; `should_process` checks 30 s). A module that runs past it is recorded as a failure such as `pe:pe.process timed out after 180s` on that file's workflow, and the rest of the workflow continues. Heavy parsers have their own, shorter limits and are killed when they pass them; the file-enrichment logs show them as warnings such as `PDF parsing failed or timed out` or `Office document parsing failed`. See [Module Timeouts and Parser Limits](enrichment_configuration.md#module-timeouts-and-parser-limits) for every setting.

A module stuck in a long computation keeps running in its thread after it timed out. When `ENRICHMENT_MODULE_MAX_STUCK_WORKERS` (16) of them are still running, new module calls fail and file-enrichment's `/healthz` returns 503, so Docker or Kubernetes restarts the container. If that happens repeatedly, `docker compose logs file-enrichment | grep -i "timed out"` shows which module and file caused it.

## Grafana

Navigating to the **Help** menu reachable in the bottom left of the Nemesis interface and clicking the `/grafana/` route link will take you to the Grafana interface. Clicking the **Metrics** Grafana link on the Help page will take you to the general metrics visualization:

![Grafana Metrics](images/grafana-metrics.png)

Clicking the **Logs** Grafana link on the Help page will take you to the general logs Loki idexing in Grafana:

![Grafana Logging](images/grafana-logging.png)

Filtering by a specific service name will allow you to drill down into the logging for that service, which can easily be searched, for example with the `nemesis-file-enrichment` service:

![Grafana Logging](images/grafana-logging-details.png)

Clicking the dashboards link in Grafana will bring you to a few preconfigured dashboards as well:

![Grafana Dashboard](images/grafana-dashboards.png)



## Tracing

Jaeger collects the traces of Dapr and the services. Open its UI from **Help > Jaeger Tracing** (at `/jaeger`, behind the same sign-in as the other operations tools, for roles with `system:Operate`); the link searches the `file-enrichment` service's `/TaskHubSidecarService/StartInstance` operation (the Dapr file_enrichment workflow trace). Grafana has Jaeger as a data source too, but can't search its traces yet: Jaeger 2.21 and later serve only the v3 query API, and Grafana's Jaeger data source still searches through the removed v1 API ([grafana-jaeger-datasource#87](https://github.com/grafana/grafana-jaeger-datasource/issues/87)).

![Jaeger traces](images/jaeger-traces.png)

Clicking a trace will give you more information on the trace:

![Jaeger trace details](images/jaeger-trace-details.png)

This can help track down locations for slowdown or other failures- for example by filtering across services for `error=true`:

![Jaeger trace error](images/jaeger-trace-error.png)

## Lazydocker

While [Lazydocker](https://github.com/jesseduffield/lazydocker) is not a Nemesis specific project, we highly recommend it for general troubleshooting when using Docker containers:

![Lazydocker](images/lazydocker.png)

Note: the CPU usage displayed in lazydocker is the CPU used by the container across all cores. So if there's 10 cores and a container is using 100% of a single core, then it'll display as 10%.