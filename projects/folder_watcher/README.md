# folder-watcher

Turns the archives and disk images dropped into the mounted container folder into imports on file-enrichment
(the coordinator), which has the archive worker extract them. The watcher parses nothing and holds no database
login, object storage credentials or archive libraries: it moves files within the folder and calls file-enrichment's
`/imports` routes through its Dapr sidecar.

How a file goes through it (see `folder_watcher/watcher.py`):

1. Every file is claimed once its size and modification time have not changed for `SETTLE_SECONDS`, except, by
   name only, the configs, hidden files and folders, partial downloads and copies (`.part`, `.crdownload`, `.tmp`,
   `~`, ...) and `Thumbs.db`/`desktop.ini`. Its name need not say its format: the archive worker decides by content,
   and a file that is no archive or disk image ends as `not_archive`, in `failed/<project id>/`.
2. Its nearest `config.yaml` (or `config.yml`, `settings.yaml`, `settings.yml`) names the project, agent, source
   and file filters. A config that can't be used, or names no project or one that does not exist, sends the file to
   `failed/unknown/`; a closed project's file goes to `failed/<project id>/`, deleted with the project.
3. The file is moved, with one rename, into `CLAIMS_PATH/<import id>/` (the archive worker mounts that folder
   read-only), and the import is submitted under that import ID.
4. When the extraction ends the file is deleted (`CLEANUP_CONTAINERS_AFTER_PROCESSING=true`) or moved to
   `completed/<project id>/`; one that was not fully extracted goes to `failed/<project id>/`.

After a restart every claim is followed up from the claims folder: a running import is waited for, one
file-enrichment does not know is submitted again under the same import ID, a finished one is disposed of.

Run exactly one replica with one process: two watchers would claim the same files.

## Settings

| Variable | Default | |
| --- | --- | --- |
| `MOUNTED_CONTAINER_PATH` | `/mounted-containers` | the folder (read-write) |
| `CLAIMS_PATH` | `/mounted-containers/.claims` | claimed files; same filesystem as the folder |
| `CLEANUP_CONTAINERS_AFTER_PROCESSING` | `true` | delete a file whose extraction succeeded |
| `SETTLE_SECONDS` | `60` | unchanged this long before it is claimed |
| `SCAN_INTERVAL_SECONDS` | `10` | between passes |
| `COORDINATOR_TIMEOUT_SECONDS` | `30` | one call to file-enrichment |

`GET /healthz` reports whether the watcher runs. `POST /internal/projects/expunge` (housekeeping, through Dapr)
removes a closed project's processed files and claims.
