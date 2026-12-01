# decompiler_service

On-demand decompilation of PE, ELF and Mach-O files, started from the **Decompile** button on a file's page.

```
web_api POST /decompile ──► decompiler/decompile_request ──► decompiler_service
    1. symbols (PE, "Resolve symbols" checked): the PDB an earlier run resolved for this PE (its `pdb` transform),
       else the enabled symbol stores, by priority
    2. the selected backend (kuna decompile-project, with kuna_pdb_path=<pdb>)
    3. outputs uploaded ──► decompiler/decompile_output ──► file_enrichment stores them as the file's transforms
```

## What a run produces

Transforms on the file, under module `decompiler:<backend>` (a re-run replaces that backend's previous output):

| Transform | Content |
|---|---|
| `decompiled_source`, `decompiled_header`, `disassembly` | the `.c`, `.h` and `.asm` (viewable in the file page) |
| `decompilation` | a zip of the whole project folder, also submitted as a file derived from the binary: its **View** button opens it in the File Viewer's ZIP Explorer |
| `pdb` | the PDB used, kept for later runs (download) |

Every transform's metadata carries the run's status (`completed`/`failed`), the decompiler, its duration and what
symbol resolution did. A failed run produces a single `decompilation` transform: the run log, with `status: failed`
and `error`.

## While it runs

`POST /decompile` adds the run's placeholder: a `decompilation` transform with `status: queued` and no file (object ID
`decompilation_placeholder_id(file, backend)`). The service marks it `running` when it takes the request up and
refreshes it every 3 seconds with `progress` (`phase`: `symbols`, `decompiling`, `finalizing`, plus
`functions_done`/`functions_total`/`functions_failed` from kuna's `--progress` file). The run's result replaces it.
The file's page shows "Queued", "Decompiling 1,240 / 3,100 functions (40%)" and so on, for everyone viewing the file.

One run per file and backend at a time: another request gets 409 until the placeholder is gone or stale (queued for
6 hours, or running with no refresh for 2 minutes: the service stopped). A stale one can be requested again.

## Symbol stores

SYMSRV-layout HTTP(S) stores in the `symbol_stores` table, one row per store, edited on the Settings page and seeded
at startup from `SYMBOL_STORES` (a JSON list; existing rows are never overwritten). All are disabled until enabled:
querying a store tells it the PDB name and GUID/age of the binary. Requests go out through the egress proxy (role
`symbols`): a store host must be on `EGRESS_PROXY_SYMBOLS_ALLOW`, or the store shows "blocked by egress proxy" on the
Settings page.

## Adding a decompiler

1. Implement `DecompilerBackend` (`decompiler_service/backends/__init__.py`) in a new module under `backends/`:
   `name`, `display_name`, `formats`, `available()`, `version()` and
   `decompile(binary, pdb, out_dir, limits, on_progress)`, which writes `.c`/`.h`/`.asm` files into `out_dir`, reports
   how far it is through `on_progress` when it can (optional), and raises `DecompileError` (with the tool's log) on
   failure.
2. Register it in `_backend_types()`.
3. Install the tool in the image, or mount it (licensed tools such as IDA or Binary Ninja), and set the path
   variable the backend reads.
4. Add its name to `DECOMPILERS` (comma-separated, default `kuna`).

The Decompile button lists every configured backend; one that isn't installed is shown as unavailable.

## Configuration

| Variable | Default | |
|---|---|---|
| `DECOMPILERS` | `kuna` | backends to offer |
| `KUNA_PATH` | `/usr/local/bin/kuna` | |
| `DECOMPILER_MAX_CONCURRENT` | `1` | runs at a time (more requests wait in the queue) |
| `DECOMPILER_TIMEOUT_SECONDS` | `1200` | per run |
| `DECOMPILER_JOBS` | `2` | decompiler worker processes per run |
| `DECOMPILER_MAX_FUNCTION_SECONDS` | `60` | per function (kuna) |
| `DECOMPILER_MAX_FUNCTION_MEMORY_MB` | unset | per function (kuna; default follows the cgroup limit) |
| `SYMBOL_STORES` | empty | stores to seed, e.g. `[{"name": "Microsoft", "url": "https://msdl.microsoft.com/download/symbols", "enabled": true, "priority": 10}]` |
| `SYMBOL_MAX_PDB_MB` | `1024` | largest PDB downloaded |
