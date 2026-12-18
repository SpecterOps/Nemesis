# archive-worker

Parses archives (ZIP, 7z, tar) and disk images for file-enrichment, the coordinator, so that hostile-file parsing
runs outside the trusted services. It is assumed compromised by any file it parses: it has no database, pub/sub or
secret store access, and writes object storage only at the IDs the coordinator derived for each job.

- Dapr activities, called across apps from the coordinator's workflows (`common.worker_contracts`):
  `worker_extract_archive_batch` (one batch of an archive import) and `worker_list_archive` (a stored archive's
  listing). The worker hosts no workflows.
- `POST /internal/zip/list` and `POST /internal/zip/read`: the bounded interactive ZIP reads web-api's MCP tools
  invoke through Dapr.

See the module docstrings of `archive_worker/engine.py` and `archive_worker/formats/` for how batches, cursors and
limits work per format.

```bash
uv sync
uv run pytest tests/
uv run ty check
```
