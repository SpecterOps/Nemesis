# decompiler_service

On-demand decompilation of PE, ELF and Mach-O files, started from the **Decompile** button on a file's page.

```
web_api POST /decompile ──► decompiler/decompile_request ──► decompiler_service
    1. symbols (PE, "Resolve symbols" checked): the PDB from the service's own cache, else from the enabled symbol
       stores, by priority (then cached)
    2. the selected backend (kuna decompile-project, with kuna_pdb_path=<pdb>)
    3. a zip of the output uploaded ──► decompiler/decompile_output ──► file_enrichment stores it as the file's
       transform and submits it as a file of its own
```

## What a run produces

One transform on the file, under module `decompiler:<backend>` (a re-run replaces that backend's previous one):
`decompilation`, a zip of the project folder (`<name>.<backend>/` with the `.c`, `.h`, `.asm` and `README.md`). The zip
is also submitted as a file derived from the binary: the transform's **View** button opens it in the File Viewer's ZIP
Explorer. Its metadata carries the run's status, the decompiler, its duration and what symbol resolution did.

A failed run's `decompilation` transform is the run log instead, with `status: failed` and `error`.

## Options

**Decompile** opens a dialog: the decompiler, its options, and (PE) **Resolve symbols**. Each backend declares its
options (`DecompilerOption`: a name, a label and fixed choices with a default); `GET /decompilers` lists them and
`POST /decompile {..., "options": {"mode": "fast"}}` sets them (left-out ones take their default; an unknown option or
value is a 400). A run records the options it used in its transform's metadata.

kuna's options:

| Option | Choices | |
|---|---|---|
| `mode` (Effort) | `auto`, `fast`, `reliable`, `aggressive` | kuna's `--mode`; `auto` picks by file size |
| `language` (Show code as) | `auto`, `c`, `rust` | `rust` adds `<name>.rs` next to the C: a project export is C-only, so it is a second pass (`kuna decompile-all --json --language rust`), roughly doubling the run. `auto` follows kuna: Rust for a binary it detects as Rust (a quick probe), else C |

## While it runs

`POST /decompile` adds the run's placeholder: a `decompilation` transform with `status: queued` and no file (object ID
`decompilation_placeholder_id(file, backend)`). The service marks it `running` when it takes the request up and
refreshes it every 3 seconds with `progress` (`phase`: `symbols`, `decompiling`, `finalizing`, plus
`functions_done`/`functions_total`/`functions_failed` from kuna's `--progress` file; `rendering` for the Rust pass).
The run's result replaces it.
The file's page shows "Queued", "Decompiling 1,240 / 3,100 functions (40%)" and so on, for everyone viewing the file.

One run per file and backend at a time: another request gets 409 until the placeholder is gone or stale (queued for
6 hours, or running with no refresh for 2 minutes: the service stopped). A stale one can be requested again.

## Symbol stores

SYMSRV-layout HTTP(S) stores in the `symbol_stores` table, one row per store, edited on the Settings page and seeded
at startup from `SYMBOL_STORES` (a JSON list; existing rows are never overwritten; empty or `[]`: none). Its default
(env.example, nemesis.toml.example's `[symbols] stores`, Helm's `decompilerService.env.symbolStores` and the code) is
Microsoft's public store, enabled, with `msdl.microsoft.com` and the Azure blob shards it redirects downloads to on the
default symbols allowlist (a regex matching exactly the shards that exist, `vsblobprodscussu1shard1`-`24` and
`vsblobprodscussu5shard1`-`90`; a new shard shows as "blocked: add <host>" and needs the regex widened). Disable it on
the Settings page to stop querying it (deleting it brings it back at the next start), or set `SYMBOL_STORES="[]"`
(`stores = []`). A store is disabled unless `"enabled": true`: querying a store tells it the PDB name and GUID/age of
the binary. Requests go out through the egress proxy (role `symbols`): a store host must be on
`EGRESS_PROXY_SYMBOLS_ALLOW` (`[egress] symbols`), or the store shows "blocked by egress proxy" on the Settings page.

## PDB cache

PDBs downloaded from symbol stores are never stored in Nemesis (no transform, no object in storage, not in the zip).
The service keeps them on its own disk (`DECOMPILER_PDB_CACHE_DIR`, a volume) in the SYMSRV layout, so decompiling the
same build again doesn't query the stores. The cache holds at most `DECOMPILER_PDB_CACHE_MB`; the least recently used
PDBs are evicted first, except one a run may still be reading. A redeploy (new volumes) empties it.

## Adding a decompiler

1. Implement `DecompilerBackend` (`decompiler_service/backends/__init__.py`) in a new module under `backends/`:
   `name`, `display_name`, `formats`, `options` (what the dialog offers; may be empty), `available()`, `version()` and
   `decompile(binary, pdb, out_dir, limits, options, on_progress)`, which writes the code (`.c` or another language),
   `.h` and `.asm` files into `out_dir`, gets every option's value (validated, defaults filled in), reports how far it is
   through `on_progress` when it can (optional), and raises `DecompileError` (with the tool's log) on failure.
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
| `SYMBOL_STORES` | `[{"name": "Microsoft", "url": "https://msdl.microsoft.com/download/symbols", "enabled": true, "priority": 10}]` | stores to seed (empty or `[]`: none) |
| `SYMBOL_MAX_PDB_MB` | `1024` | largest PDB downloaded |
| `DECOMPILER_PDB_CACHE_MB` | `4096` | the PDB cache's size (`0`: no cache) |
