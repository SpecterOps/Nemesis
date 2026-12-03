"""PDB resolution from symbol stores (SYMSRV HTTP layout), before a PE is decompiled.

Stores are the enabled `symbol_stores` rows, tried by priority. For a PE whose CodeView record names `<pdb>` with
GUID/age, a store serves `{url}/<pdb>/<GUID><AGE>/<pdb>`, or the CAB-compressed `<pd_>` variant, or a `file.ptr`
pointing elsewhere. Requests leave through the egress proxy (role "symbols"), so a store host must be on
EGRESS_PROXY_SYMBOLS_ALLOW; a refusal by the proxy is reported as such on the store's row.

The store queried learns the PDB name and GUID/age of the binary; that is why stores are opt-in and the user can turn
symbol resolution off per decompilation.
"""

import asyncio
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit

import asyncpg
import httpx
from common.logger import get_logger
from common.models import CodeViewInfo, SymbolStore
from common.settings import load_settings
from pydantic import TypeAdapter, ValidationError

from decompiler_service.settings import SymbolSettings

logger = get_logger(__name__)

# Every MSF 7.0 PDB starts with this; anything else a store returns (an HTML error page with status 200...) is a miss
MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
CAB_MAGIC = b"MSCF"
MAX_PTR_BYTES = 4096

FetchStatus = Literal["found", "missing", "error", "blocked"]


@dataclass(frozen=True)
class StoreEntry:
    store: SymbolStore
    secret: str | None = None


@dataclass(frozen=True)
class ResolvedPdb:
    store: str
    path: Path


@dataclass
class Unresolved:
    tried: list[tuple[str, FetchStatus, str | None]] = field(default_factory=list)


@dataclass(frozen=True)
class FetchResult:
    status: FetchStatus
    error: str | None = None


class FetchError(Exception):
    def __init__(self, status: FetchStatus, message: str) -> None:
        super().__init__(message)
        self.status: FetchStatus = status


class SymbolStoreConfig(SymbolStore):
    """A SYMBOL_STORES entry: a store, optionally with its secret (startup configuration only)."""

    secret: str | None = None


def max_pdb_bytes() -> int:
    return load_settings(SymbolSettings).symbol_max_pdb_mb * 1024 * 1024


def symbol_urls(store_url: str, codeview: CodeViewInfo) -> tuple[str, str, str]:
    """The (pdb, compressed pd_, file.ptr) URLs of a PDB in a SYMSRV-layout store."""
    name = quote(codeview.pdb_name, safe="")
    base = f"{store_url.rstrip('/')}/{name}/{codeview.guid}{codeview.age:X}"
    return f"{base}/{name}", f"{base}/{quote(codeview.pdb_name[:-1] + '_', safe='')}", f"{base}/file.ptr"


def auth_headers(entry: StoreEntry) -> dict[str, str]:
    if not entry.secret or entry.store.auth_type == "none":
        return {}
    if entry.store.auth_type == "bearer":
        return {"Authorization": f"Bearer {entry.secret}"}
    import base64

    return {"Authorization": "Basic " + base64.b64encode(entry.secret.encode()).decode()}


async def load_stores(pool: asyncpg.Pool) -> list[StoreEntry]:
    """Enabled stores in priority order (rows that don't validate are skipped with a log)."""
    rows = await pool.fetch(
        "SELECT name, url, enabled, priority, auth_type, auth_secret FROM symbol_stores"
        " WHERE enabled ORDER BY priority, name"
    )
    entries = []
    for row in rows:
        try:
            store = SymbolStore(
                name=row["name"], url=row["url"], enabled=True, priority=row["priority"], auth_type=row["auth_type"]
            )
        except ValidationError as e:
            logger.warning("Skipping an invalid symbol store row", store=row["name"], error=str(e))
            continue
        entries.append(StoreEntry(store, row["auth_secret"] or None))
    return entries


async def record_status(pool: asyncpg.Pool, name: str, result: FetchResult) -> None:
    try:
        await pool.execute(
            "UPDATE symbol_stores SET last_status = $2, last_error = $3, last_checked_at = now() WHERE name = $1",
            name,
            result.status,
            result.error,
        )
    except Exception as e:
        logger.warning("Could not record symbol store status", store=name, error=str(e))


# Seeded when SYMBOL_STORES is unset or empty: Microsoft's public store, enabled (its downloads redirect to Azure blob
# shards, vsblobprodscussu{1,5}shardN.blob.core.windows.net, in the default symbols egress allowlist).
# SYMBOL_STORES="[]" seeds nothing.
DEFAULT_SYMBOL_STORES = json.dumps(
    [{"name": "Microsoft", "url": "https://msdl.microsoft.com/download/symbols", "enabled": True, "priority": 100}]
)


async def seed_stores(pool: asyncpg.Pool, configured: str | None = None) -> int:
    """Insert the SYMBOL_STORES (JSON list) entries missing by name, or DEFAULT_SYMBOL_STORES when it is unset or
    empty; existing rows keep their (UI) settings, so a store disabled on the Settings page stays disabled."""
    raw = configured if configured is not None else load_settings(SymbolSettings).symbol_stores
    if not raw.strip():
        raw = DEFAULT_SYMBOL_STORES
    try:
        stores = TypeAdapter(list[SymbolStoreConfig]).validate_json(raw)
    except ValidationError as e:
        logger.exception("SYMBOL_STORES is not a valid list of symbol stores; nothing seeded", error=str(e))
        return 0
    added = 0
    for store in stores:
        result = await pool.execute(
            "INSERT INTO symbol_stores (name, url, enabled, priority, auth_type, auth_secret)"
            " VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (name) DO NOTHING",
            store.name,
            store.url,
            store.enabled,
            store.priority,
            store.auth_type,
            store.secret,
        )
        added += result == "INSERT 0 1"
    logger.info("Seeded symbol stores", configured=len(stores), added=added)
    return added


async def _download(
    client: httpx.AsyncClient, url: str, dest: Path, headers: dict[str, str], limit: int
) -> FetchResult:
    """Stream `url` to `dest`; found/missing/error/blocked (a proxy refusal)."""
    try:
        async with client.stream("GET", url, headers=headers) as response:
            if response.status_code == 404:
                return FetchResult("missing")
            if response.status_code == 403 and urlsplit(url).scheme == "http":
                # Over plain HTTP the egress proxy answers itself, so its refusal looks like the store's
                return FetchResult("error", f"HTTP 403: refused by the store, or {_blocked_message(url)}")
            if response.status_code != 200:
                return FetchResult("error", f"HTTP {response.status_code} from {urlsplit(url).hostname}")
            declared = response.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > limit:
                return FetchResult("error", f"PDB is larger than the {limit // (1024 * 1024)} MB limit")
            size = 0
            # Blocking writes on purpose: a chunk written to the page cache costs less than a thread hop (measured
            # for nemesis_cli.c2_download_state.stream_response_to_file, which does the same)
            with dest.open("wb") as out:  # noqa: ASYNC240
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > limit:
                        raise FetchError("error", f"PDB is larger than the {limit // (1024 * 1024)} MB limit")
                    out.write(chunk)
            return FetchResult("found")
    except FetchError as e:
        await _remove(dest)
        return FetchResult(e.status, str(e))
    except httpx.ProxyError as e:
        await _remove(dest)
        # The egress proxy refuses CONNECT to hosts not on the symbols role's allowlist (403). Name the host it refused:
        # after a redirect (msdl.microsoft.com sends downloads to a CDN) that is not the store's own host.
        try:
            refused = str(e.request.url)
        except RuntimeError:  # no request attached
            refused = url
        return FetchResult("blocked", f"{_blocked_message(refused)} ({e})")
    except httpx.HTTPError as e:
        await _remove(dest)
        return FetchResult("error", f"{type(e).__name__}: {e}"[:500])


async def _remove(path: Path) -> None:
    """Delete a partial download, on a thread: unlinking a large file blocks for ~20 ms per 200 MB."""
    await asyncio.to_thread(path.unlink, missing_ok=True)


def _blocked_message(url: str) -> str:
    return f"blocked by egress proxy: add {urlsplit(url).hostname} to EGRESS_PROXY_SYMBOLS_ALLOW and restart Nemesis"


def _is_msf_pdb(path: Path) -> bool:
    with path.open("rb") as f:
        return f.read(len(MSF7_MAGIC)) == MSF7_MAGIC


async def _expand_cab(cab: Path, dest: Path, pdb_name: str) -> bool:
    """Extract the PDB from a .pd_ CAB with cabextract (only that member, into a fresh directory)."""
    if not shutil.which("cabextract"):
        return False
    out_dir = cab.parent / "cab"
    out_dir.mkdir(exist_ok=True)
    process = await asyncio.create_subprocess_exec(
        "cabextract", "-q", "-d", str(out_dir), "-F", pdb_name, str(cab),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )  # fmt: skip
    try:
        await asyncio.wait_for(process.wait(), timeout=300)
    except TimeoutError:
        process.kill()
        return False
    extracted = out_dir / pdb_name
    if process.returncode != 0 or not extracted.is_file() or extracted.is_symlink():
        return False
    extracted.replace(dest)
    return True


async def fetch_from_store(
    client: httpx.AsyncClient, entry: StoreEntry, codeview: CodeViewInfo, workdir: Path, limit: int
) -> tuple[FetchResult, Path | None]:
    """Try one store: the PDB, then the CAB variant, then a file.ptr redirect to an http(s) URL."""
    pdb_url, cab_url, ptr_url = symbol_urls(entry.store.url, codeview)
    headers = auth_headers(entry)
    dest = workdir / codeview.pdb_name

    result = await _download(client, pdb_url, dest, headers, limit)
    if result.status == "found":
        return (result, dest) if _is_msf_pdb(dest) else (FetchResult("missing", "store returned a non-PDB"), None)
    if result.status != "missing":
        return result, None

    cab = workdir / (codeview.pdb_name[:-1] + "_")
    result = await _download(client, cab_url, cab, headers, limit)
    if result.status == "found":
        with cab.open("rb") as f:
            is_cab = f.read(4) == CAB_MAGIC
        if is_cab and await _expand_cab(cab, dest, codeview.pdb_name) and _is_msf_pdb(dest):
            return FetchResult("found"), dest
        return FetchResult("error", "could not extract the compressed (.pd_) PDB"), None
    if result.status != "missing":
        return result, None

    ptr = workdir / "file.ptr"
    result = await _download(client, ptr_url, ptr, headers, MAX_PTR_BYTES)
    if result.status != "found":
        return result, None
    target = ptr.read_text(errors="replace").strip()
    if target.startswith("PATH:") and target[5:].startswith(("http://", "https://")):
        redirected = await _download(client, target[5:], dest, {}, limit)
        if redirected.status == "found" and _is_msf_pdb(dest):
            return redirected, dest
        return (
            redirected if redirected.status != "found" else FetchResult("missing", "file.ptr target is not a PDB")
        ), None
    return FetchResult("missing", "file.ptr points outside HTTP(S)"), None


async def resolve(
    pool: asyncpg.Pool, codeview: CodeViewInfo, workdir: Path, client: httpx.AsyncClient | None = None
) -> ResolvedPdb | Unresolved:
    """Find the PE's PDB in the enabled stores, in priority order; record each store's outcome on its row."""
    stores = await load_stores(pool)
    unresolved = Unresolved()
    if not stores:
        return unresolved
    own_client = client is None
    client = client or httpx.AsyncClient(
        timeout=httpx.Timeout(30.0, read=120.0), follow_redirects=True, max_redirects=5, trust_env=True
    )
    try:
        limit = max_pdb_bytes()
        for entry in stores:
            store_dir = workdir / f"store-{len(unresolved.tried)}"
            store_dir.mkdir(parents=True, exist_ok=True)
            result, path = await fetch_from_store(client, entry, codeview, store_dir, limit)
            await record_status(pool, entry.store.name, result)
            logger.info("Queried symbol store", store=entry.store.name, status=result.status, pdb=codeview.pdb_name)
            if result.status == "found" and path is not None:
                return ResolvedPdb(entry.store.name, path)
            unresolved.tried.append((entry.store.name, result.status, result.error))
        return unresolved
    finally:
        if own_client:
            await client.aclose()
