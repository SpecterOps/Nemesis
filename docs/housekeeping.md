# Housekeeping

The [housekeeping](https://github.com/SpecterOps/Nemesis/tree/main/projects/housekeeping/) service handles the automated cleanup of expired files and database entries.

This service periodically checks for files and database entries that have passed their expiration date and removes them from both the object store (the bundled SeaweedFS, or an external S3 store) and the database tables. This helps maintain system performance and ensures compliance with data retention policies.

When the serivce runs, entries in the database with an "expiration" datetime value past the current time will be removed, along with their associated files in the object store.

Records with no expiration of their own are kept for `DEFAULT_EXPIRATION_DAYS` after they end:

- **Agent runs** about a file or finding go with it. Other runs (report synthesis, text input) are deleted `DEFAULT_EXPIRATION_DAYS` after they finished; queued and running ones are never deleted. A batch of runs is deleted when it has no runs left, or when it is that old and nothing in it is still to run; its remaining runs are kept and follow their own rule.
- **MCP actions** lose their content (arguments, summary, note, result, error) `DEFAULT_EXPIRATION_DAYS` after they were decided, and keep the record of who asked, the tool, the outcome and the times ([details](mcp.md#approving-and-rejecting)).
- **Agent spend** (what each agent cost, for its budget) is kept as long as the longest agent budget period, and at least 30 days.

The `all` cleanup (`POST /trigger-cleanup` with `{"expiration": "all"}`) ignores these ages, except for agent spend, which it keeps so that a purge does not reset the agents' budgets, and unfinished runs about no file and undecided actions, which it leaves alone (runs about a file still go with the file).

## Features

- Scheduled daily cleanup of expired data (configurable)
- Handles deletion of files from the object store
- Cleans up related database entries
- Supports manual triggering of cleanup jobs
- Maintains proper logging of cleanup activities

## Configuration

The service can be configured using environment variables:

- `CLEANUP_SCHEDULE`: Cron expression for the cleanup schedule (default: `0 0 * * *` - midnight every day)
- `LOG_LEVEL`: Set the logging level (default: `INFO`)

These ENV variables can be adjusted in the [docker-compose.yml](https://github.com/SpecterOps/Nemesis/tree/main/docker-compose.yml) file.

## Endpoints

- `GET /healthz`: Health check endpoint for Docker healthcheck
- `GET /`: Service information
- `POST /trigger-cleanup`: Manually trigger a cleanup job
