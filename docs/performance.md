# Nemesis Performance Tuning

This document details different ways to monitor and tune Nemesis's performance. Nemesis performs differently depending on a variety of factors, including the host's architecture and resources (particularly CPU, RAM, and disk speed) and the workload (e.g. the # of files and imbalances in the number of documents, .NET assemblies, source code, etc.).

If workflows begin to fail, or you are experiencing major performance issues, there are a few tunable settings that can help. Alternatively, if your performance is fine already and you want to potentially increase performance more or potentially reduce CPU/RAM usage (to save $$$), you can adjust these values. This document primarily focuses on increasing performance, but you can of course adjust the settings down to decrease resources.

# Hardware Resourcing
The first thing to check is if Nemesis has enough hardware resources.

## CPU

Under load, monitor CPU usage (e.g. with `top`/`htop` or the "Node Exporter" Grafana dashboard (if monitoring is enabled in Nemesis). If all cores are at lower utilization or not maxed out, continue following through this guide. Otherwise, you'll need to increase CPU resources for Nemesis since Nemesis is primarily CPU bound.

## RAM
Under load, monitor RAM usage (e.g. with `top`/`htop`, `free -h`, or the "Node Exporter" Grafana dashboard if monitoring is enabled in Nemesis). Ensure that all memory is not being used; otherwise, you will need to increase RAM.

Note that Nemesis will buffer/cache memory if it can. SeaweedFS in particular will use any available RAM to cache file data in RAM. This memory is reclaimable, and therefore is still useable by other services/applications. We recommend having at least 1Gb of cache memory available. More may improve performance, but for the most part Nemesis is CPU bound, not RAM bound. You can apply [docker compose memory limits](https://docs.docker.com/reference/compose-file/deploy/#resources) to specific services if you want to constrain how much RAM SeaweedFS consumes.

## Disk
The requirements will vary widely here depending on your workload size. A general rule of thumb is 3x the size of all the files being uploaded. Use SSDs if possible.

# Analyzing Your Workload
## Analyzing Queues
Normally people realize Nemesis isn't going fast enough after uploading a bunch of files and it taking forever to process. Usually this is indicative that files get queued up for processing, but aren't processed fast enough. You can confirm this by [analyzing the message queues](./troubleshooting.md#analyze-message-queues) in Nemesis/RabbitMQ.

In RabbitMQ, `Ready` counts signify messages waiting to be processed and the `delivery / get` rates (messages per second) will give you an idea of the processing speed. The following table maps the service to queue mappings:

| Docker Service      | Queue Name                      | Description                                                                               |
|---------------------|---------------------------------|-------------------------------------------------------------------------------------------|
| file_enrichment     | files-new_file                  | Uploaded files that haven't begun processing                                              |
| document_conversion | files-document_conversion_input | Files waiting to go through document_conversion (strings, text extraction, PDF conversion) |
| dotnet_service      | dotnet-dotnet_input             | Files waiting for .NET decompilation and inspect assembly                                 |
| titus-scanner       | titus-titus_input               | Files waiting to be scanned by titus                                                      |

If the queue message rates are too slow, you can adjust some settings to try and increase performance. The following sections detail the best bang-for-the-buck service-specific adjustments you can make.

### file_enrichment
Every uploaded file is first placed on the `files-new_file` queue. The file_enrichment service consumes files from the queue and processes each one with the [applicable enrichment modules](https://github.com/SpecterOps/Nemesis/tree/main/libs/file_enrichment_modules). To improve file_enrichment performance, analyze its CPU usage with `docker compose stats file-enrichment` or in the "Docker Monitoring" dashboard in Grafana.

The first thing to tune is making sure file_enrichment is efficiently using a single core (each file_enrichment container mostly runs Python code on one core at a time: enrichment modules run on a few worker threads, `ENRICHMENT_MODULE_WORKERS`, and the heavier parsers - Office, certificates, PDF, LSASS dumps, registry hives - in a small pool of worker processes, `ISOLATED_PARSER_WORKERS`; see [Module Timeouts and Parser Limits](enrichment_configuration.md#module-timeouts-and-parser-limits)). Good utilization will look like ~90-110% CPU usage. i.e. the worker thread is taking full advantage of a single core. If CPU utilization is low, increase the number of workers with the `ENRICHMENT_MAX_PARALLEL_WORKFLOWS` environment variable (default is 5, meaning 5 workers). You'll also want to make sure this isn't set too high, causing workers to compete for CPU amongst themselves. If you raise the worker count, keep Dapr's RabbitMQ `prefetchCount` in [files.yaml](https://github.com/SpecterOps/Nemesis/blob/main/infra/dapr/components/pubsub/files.yaml) at about twice the number of workers (it is 10 for the default 5): prefetched messages wait unacknowledged, and RabbitMQ redelivers any held longer than its `consumer_timeout` (see [Troubleshooting](troubleshooting.md#failed-messages-dead-letter-queues)).

If additional cores are available, you can scale the file_enrichment container by adding replicas. Do this by modifying both the [compose.yaml](https://github.com/SpecterOps/Nemesis/blob/main/compose.yaml#L327) and [compose.prod.yaml](https://github.com/SpecterOps/Nemesis/blob/main/compose.prod.build.yaml#L34) files, uncommenting the disabled `file-enrichment-###` placeholder replicas therein. Feel free to add more by following the same pattern, if wanted.

### document_conversion
Every file is added to the `files-document_conversion_input` queue. The document_conversion service consumes files from the queue and extracts text, runs `strings` on the file, and converts documents to PDFs. To improve document_conversion performance, analyze its CPU usage with `docker compose stats document-conversion` or in the "Docker Monitoring" dashboard in Grafana. The document_conversion service can take full advantage of parallelism (so adding replicas is not necessary since a single instance can utilize multiple cores). However, the [compose.yaml](https://github.com/SpecterOps/Nemesis/blob/main/compose.yaml#L565) has [resource limits](https://docs.docker.com/reference/compose-file/deploy/#resources) that restrict the document-conversion service to 2 cores by default (adjust it if needed). In addition, you can adjust the `DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS` environment variable to adjust the number of documents converted at once (5 by default).

### titus-scanner
Every text file is added to the `titus-titus_input` queue. The titus-scanner service consumes files from the queue and scans them with titus. To improve titus-scanner performance, analyze its CPU usage with `docker compose stats titus-scanner` or in the "Docker Monitoring" dashboard in Grafana. The titus-scanner service can take full advantage of parallelism (so adding replicas is not necessary since a single instance can utilize multiple cores). However, the [compose.yaml](https://github.com/SpecterOps/Nemesis/blob/main/compose.yaml#L129) has [resource limits](https://docs.docker.com/reference/compose-file/deploy/#resources) that restrict the titus-scanner service to 2 cores by default (adjust it if needed). In addition, you can adjust the `TITUS_MAX_CONCURRENT_FILES` environment variable to adjust the number of workers (2 workers by default). It's recommended to set `TITUS_MAX_CONCURRENT_FILES` to the same number of cores given to the service.


# Dapr Scaling
Nemesis uses [Dapr Workflows](https://docs.dapr.io/developing-applications/building-blocks/workflow/workflow-overview/) to build durable and reliable enrichment pipelines. Underneath, the workflows are managed by Dapr's scheduler service, which shares usage of the Postgres database with Nemesis.

You may need to scale the Dapr infrastructure if you considerably increase the performance of the file_enrichment and/or document_conversion services. Scaling Dapr is beyond the scope of this document, but here's some indicators when you may need to:
- Significant sustained CPU usage (> 80%-90%) by the scheduler container and/or Postgres container.
- Workflows begin failing frequently.
- You notice frequent activity failures/retries in the traces (Grafana, Tempo data source).

If this is the case, first try increasing the number of scheduler instances ([example](https://github.com/olitomlinson/dapr-workflow-testing/blob/main/compose-1-3.yml#L111-L152)). Dapr does not support more than 3 scheduler instances unless you migrate to using [an external etcd store](https://docs.dapr.io/concepts/dapr-services/scheduler/#external-etcd-database). If Postgres begins to be the bottleneck, you may consider using a separate Postgres instance to store Dapr state.

## Workflow worker limits
file_enrichment, document_conversion and agents enable Dapr's `WorkflowsFastPath` feature in their Dapr configurations (`infra/dapr/configuration/`), so the sidecar drives activities and timers itself instead of round-tripping through scheduler reminders. Don't add `spec.workflow` concurrency limits to those configurations: Dapr turns the fast path off when they are set.

Workflow activities run as native async activities, so a running activity does not hold a thread. The Python workflow worker's limits are set with these environment variables (defaults in parentheses):

| Variable | Default | Description |
| --- | --- | --- |
| `WORKFLOW_MAX_CONCURRENT_ACTIVITIES` | 100 | Activities a service runs at once |
| `WORKFLOW_MAX_CONCURRENT_ORCHESTRATIONS` | 100 | Workflow (orchestrator) steps a service runs at once |
| `WORKFLOW_THREAD_POOL_WORKERS` | 16 | Threads for orchestrator replays and for sending results to the sidecar |

The number of files processed at once is still set by `ENRICHMENT_MAX_PARALLEL_WORKFLOWS` and `DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS`.

Additional resources:
- [Tuning Dapr Scheduler for Production](https://www.diagrid.io/blog/tuning-dapr-scheduler-for-production)
- [Dapr Scheduler control plane service overview](https://docs.dapr.io/concepts/dapr-services/scheduler/)

# Known Limitations

## Text, hash and path searches do not use their indexes

**Status: open, not fixed.** Found on 2026-12-07 while testing the MCP server; it applies equally to the web UI and REST API, which run as the same database role (`nemesis_api`).

Projects are kept apart by PostgreSQL row-level security: every query a user runs has the project policy's conditions added to it. PostgreSQL will not use an index for a user's own condition on a table with such a policy unless the operator's function is marked `LEAKPROOF` (a function that is not could raise an error that reveals a hidden row). Three operators Nemesis searches with are not marked that way:

| Search | Operator (function) | Index that goes unused |
|---|---|---|
| File content, full text | `@@` (`ts_match_vq`) | `idx_plaintext_content_vector` |
| File by hash | jsonb `@>` (`jsonb_contains`) | `idx_files_enriched_hashes` |
| Path contains | `ILIKE` (`texticlike`) | `idx_files_enriched_path_trgm` |

So each of these is evaluated on every row the user can see. Results are correct and project isolation is not affected; only speed is. The cost grows with the amount of data a user can see. Measured in a test PostgreSQL 18.7 with 300,000 single-chunk files in three projects, for a user who sees two of them:

| Search | As `nemesis_api` (row-level security) | As the owner (index used) |
|---|---|---|
| Full text | 607 to 905 ms | 3 to 4 ms |
| Hash | 64 to 82 ms | under 1 ms |
| Path contains | 109 to 121 ms | 3 to 50 ms |

It has not been measured on a production deployment. A larger test (200,000 files, 1.2 million chunks, 440 MB of text, as `nemesis_api`) is in [the MCP page](mcp.md#search_content): `search_content` is fast for words that are common, and takes 0.3 to 1.3 s for rare or absent ones, because it then tests every visible chunk. Even as the owner the planner does not use `idx_plaintext_content_vector` for the real query (it walks the files newest first, as the `ORDER BY` suggests and cannot tell a rare word from a common one), so marking the operators leakproof is not enough by itself: the query would also need a plan that starts from the match for rare words. A strict expected-failure test, `test_search_content_query_can_use_the_text_index_as_nemesis_api` in `projects/web_api/tests/mcp/test_mcp_integration_tools.py`, records the limitation and will start failing (as a reminder to remove the marker) once the index is used.

Remedies tried in a test database, none adopted:

- **Mark the three functions `LEAKPROOF`.** All three searches then use their index (full text: 1 to 8 ms), and access control stays in row-level security. It needs a superuser, is not carried by a schema-only `pg_dump`, and nobody has yet audited those functions for error messages that could reveal row contents. This is the most likely fix, after that audit.
- **A `project` column on `plaintext_content` with a simpler policy.** Still no index use; about twice as fast.
- **A `SECURITY DEFINER` search function joined back to the protected tables.** Index used, but called directly it returns the IDs of matching chunks in projects the caller cannot see.
- **A plain owner-run view holding the project filter.** Index used, but access control moves out of row-level security into the view.
- **A `security_barrier` view, or a `SECURITY INVOKER` function.** No gain.

Not tried: a custom leakproof operator added to the index's operator family.
