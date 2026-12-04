"""Symbol store queries: SYMSRV URLs, fetch outcomes, store order, status recording and seeding (HTTP and the
database are faked)."""

import shutil

import httpx
import pytest
from common.models import CodeViewInfo, SymbolStore
from decompiler_service import symbols

GUID = "030201000504070608090A0B0C0D0E0F"
CV = CodeViewInfo(guid=GUID, age=26, pdb_name="Prog.pdb", symbol_key=f"Prog.pdb/{GUID}1A/Prog.pdb")
PDB = symbols.MSF7_MAGIC + b"\x00" * 64


class FakePool:
    """symbol_stores rows in memory; records status updates and inserts."""

    def __init__(self, rows=()):
        self.rows = list(rows)
        self.statuses: list[tuple] = []
        self.inserted: list[tuple] = []

    async def fetch(self, query, *args):
        return sorted((r for r in self.rows if r["enabled"]), key=lambda r: (r["priority"], r["name"]))

    async def execute(self, query, *args):
        if query.startswith("UPDATE symbol_stores"):
            self.statuses.append(args)
            return "UPDATE 1"
        if query.startswith("INSERT INTO symbol_stores"):
            if any(r["name"] == args[0] for r in self.rows):
                return "INSERT 0 0"
            self.rows.append(
                dict(zip(["name", "url", "enabled", "priority", "auth_type", "auth_secret"], args, strict=True))
            )
            self.inserted.append(args)
            return "INSERT 0 1"
        raise AssertionError(query)


def row(name, url, priority=10, enabled=True, auth_type="none", secret=None):
    return {
        "name": name,
        "url": url,
        "enabled": enabled,
        "priority": priority,
        "auth_type": auth_type,
        "auth_secret": secret,
    }


def client_for(routes: dict[str, httpx.Response | Exception], seen: list | None = None) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append((str(request.url), request.headers.get("authorization")))
        outcome = routes.get(str(request.url), httpx.Response(404))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)


def test_symsrv_urls():
    pdb, cab, ptr = symbols.symbol_urls("https://sym.example.com/symbols/", CV)
    assert pdb == f"https://sym.example.com/symbols/Prog.pdb/{GUID}1A/Prog.pdb"
    assert cab == f"https://sym.example.com/symbols/Prog.pdb/{GUID}1A/Prog.pd_"
    assert ptr == f"https://sym.example.com/symbols/Prog.pdb/{GUID}1A/file.ptr"


def test_names_with_spaces_are_quoted():
    cv = CodeViewInfo(guid=GUID, age=1, pdb_name="My Prog.pdb", symbol_key=f"My Prog.pdb/{GUID}1/My Prog.pdb")
    assert symbols.symbol_urls("https://s.example", cv)[0] == f"https://s.example/My%20Prog.pdb/{GUID}1/My%20Prog.pdb"


@pytest.mark.parametrize(
    ("auth_type", "secret", "header"),
    [("none", "x", None), ("bearer", "tok", "Bearer tok"), ("basic", "u:p", "Basic dTpw"), ("bearer", None, None)],
)
def test_auth_headers(auth_type, secret, header):
    entry = symbols.StoreEntry(SymbolStore(name="s", url="https://s.example", auth_type=auth_type), secret)
    assert symbols.auth_headers(entry).get("Authorization") == header


@pytest.mark.asyncio
async def test_first_store_with_the_pdb_wins_in_priority_order(tmp_path):
    pool = FakePool(
        [
            row("Second", "https://b.example", priority=20),
            row("First", "https://a.example", priority=10),
            row("Disabled", "https://c.example", priority=0, enabled=False),
            row("Third", "https://d.example", priority=30),
        ]
    )
    seen: list = []
    client = client_for({symbols.symbol_urls("https://b.example", CV)[0]: httpx.Response(200, content=PDB)}, seen)
    result = await symbols.resolve(pool, CV, tmp_path, client)

    assert isinstance(result, symbols.ResolvedPdb) and result.store == "Second"
    assert result.path.read_bytes() == PDB and result.path.name == "Prog.pdb"
    queried_hosts = [httpx.URL(url).host for url, _ in seen]
    assert queried_hosts[0] == "a.example" and "c.example" not in queried_hosts and "d.example" not in queried_hosts
    assert [s[:2] for s in pool.statuses] == [("First", "missing"), ("Second", "found")]


@pytest.mark.asyncio
async def test_secret_is_sent_and_not_leaked_to_other_stores(tmp_path):
    pool = FakePool(
        [
            row("Corp", "https://corp.example", 1, auth_type="bearer", secret="s3cret"),
            row("Pub", "https://pub.example", 2),
        ]
    )
    seen: list = []
    await symbols.resolve(pool, CV, tmp_path, client_for({}, seen))
    assert {auth for url, auth in seen if "corp.example" in url} == {"Bearer s3cret"}
    assert {auth for url, auth in seen if "pub.example" in url} == {None}


@pytest.mark.asyncio
async def test_non_pdb_content_is_a_miss(tmp_path):
    pool = FakePool([row("S", "https://s.example")])
    client = client_for(
        {symbols.symbol_urls("https://s.example", CV)[0]: httpx.Response(200, content=b"<html>login</html>")}
    )
    result = await symbols.resolve(pool, CV, tmp_path, client)
    assert isinstance(result, symbols.Unresolved)
    assert pool.statuses[0][1] == "missing"


@pytest.mark.asyncio
async def test_proxy_refusal_is_reported_as_blocked(tmp_path):
    pool = FakePool([row("S", "https://s.example")])
    client = client_for({symbols.symbol_urls("https://s.example", CV)[0]: httpx.ProxyError("403 Forbidden")})
    result = await symbols.resolve(pool, CV, tmp_path, client)
    assert isinstance(result, symbols.Unresolved)
    name, status, error = pool.statuses[0]
    assert (name, status) == ("S", "blocked")
    assert "EGRESS_PROXY_SYMBOLS_ALLOW" in error and "s.example" in error


@pytest.mark.asyncio
async def test_server_error_is_recorded_and_the_next_store_tried(tmp_path):
    pool = FakePool([row("Bad", "https://bad.example", 1), row("Good", "https://good.example", 2)])
    client = client_for(
        {
            symbols.symbol_urls("https://bad.example", CV)[0]: httpx.Response(500),
            symbols.symbol_urls("https://good.example", CV)[0]: httpx.Response(200, content=PDB),
        }
    )
    result = await symbols.resolve(pool, CV, tmp_path, client)
    assert isinstance(result, symbols.ResolvedPdb) and result.store == "Good"
    assert pool.statuses[0][:2] == ("Bad", "error") and "HTTP 500" in pool.statuses[0][2]


@pytest.mark.asyncio
async def test_size_cap(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMBOL_MAX_PDB_MB", "1")
    pool = FakePool([row("S", "https://s.example")])
    big = symbols.MSF7_MAGIC + b"\x00" * (2 * 1024 * 1024)
    client = client_for({symbols.symbol_urls("https://s.example", CV)[0]: httpx.Response(200, content=big)})
    result = await symbols.resolve(pool, CV, tmp_path, client)
    assert isinstance(result, symbols.Unresolved)
    assert pool.statuses[0][1] == "error" and "limit" in pool.statuses[0][2]
    assert not list(tmp_path.rglob("Prog.pdb"))  # the partial download is removed


@pytest.mark.asyncio
async def test_file_ptr_to_http_is_followed(tmp_path):
    pool = FakePool([row("S", "https://s.example")])
    _, _, ptr = symbols.symbol_urls("https://s.example", CV)
    client = client_for(
        {
            ptr: httpx.Response(200, content=b"PATH:https://mirror.example/Prog.pdb"),
            "https://mirror.example/Prog.pdb": httpx.Response(200, content=PDB),
        }
    )
    result = await symbols.resolve(pool, CV, tmp_path, client)
    assert isinstance(result, symbols.ResolvedPdb) and result.path.read_bytes() == PDB


@pytest.mark.asyncio
async def test_file_ptr_to_a_share_is_a_miss(tmp_path):
    pool = FakePool([row("S", "https://s.example")])
    _, _, ptr = symbols.symbol_urls("https://s.example", CV)
    client = client_for({ptr: httpx.Response(200, content=b"PATH:\\\\fileserver\\symbols\\Prog.pdb")})
    assert isinstance(await symbols.resolve(pool, CV, tmp_path, client), symbols.Unresolved)
    assert pool.statuses[0][1] == "missing"


@pytest.mark.asyncio
@pytest.mark.skipif(not shutil.which("cabextract"), reason="cabextract not installed (it is in the service image)")
async def test_compressed_pdb_is_extracted(tmp_path):
    from cabarchive import CabArchive, CabFile

    archive = CabArchive()
    archive["Prog.pdb"] = CabFile(PDB)
    pool = FakePool([row("S", "https://s.example")])
    _, cab, _ = symbols.symbol_urls("https://s.example", CV)
    client = client_for({cab: httpx.Response(200, content=archive.save(compress=True))})
    result = await symbols.resolve(pool, CV, tmp_path, client)
    assert isinstance(result, symbols.ResolvedPdb) and result.path.read_bytes() == PDB


@pytest.mark.asyncio
async def test_no_enabled_store_queries_nothing(tmp_path):
    seen: list = []
    result = await symbols.resolve(
        FakePool([row("S", "https://s.example", enabled=False)]), CV, tmp_path, client_for({}, seen)
    )
    assert isinstance(result, symbols.Unresolved) and seen == []


@pytest.mark.asyncio
async def test_seeding_adds_missing_stores_only():
    pool = FakePool([row("Microsoft", "https://ui-edited.example", enabled=False)])
    configured = (
        '[{"name": "Microsoft", "url": "https://msdl.microsoft.com/download/symbols", "enabled": true},'
        ' {"name": "Corp", "url": "https://sym.corp.example/", "auth_type": "bearer", "secret": "t", "priority": 5}]'
    )
    assert await symbols.seed_stores(pool, configured) == 1
    microsoft = next(r for r in pool.rows if r["name"] == "Microsoft")
    assert microsoft["url"] == "https://ui-edited.example" and microsoft["enabled"] is False  # UI edits kept
    assert pool.inserted == [("Corp", "https://sym.corp.example", False, 5, "bearer", "t")]


@pytest.mark.asyncio
@pytest.mark.parametrize("configured", ["not json", '[{"name": "x", "url": "ftp://x"}]', '{"name": "x"}'])
async def test_invalid_configuration_seeds_nothing(configured):
    pool = FakePool()
    assert await symbols.seed_stores(pool, configured) == 0
    assert pool.inserted == []


@pytest.mark.asyncio
async def test_invalid_rows_are_skipped(tmp_path):
    pool = FakePool([row("Bad", "gopher://x.example", 1), row("Good", "https://good.example", 2)])
    seen: list = []
    await symbols.resolve(pool, CV, tmp_path, client_for({}, seen))
    assert all("good.example" in url for url, _ in seen)


@pytest.mark.asyncio
async def test_a_blocked_redirect_names_the_host_the_proxy_refused(tmp_path):
    """msdl.microsoft.com redirects downloads to a CDN: allowing the store's host alone isn't enough."""
    pool = FakePool([row("Microsoft", "https://msdl.example")])
    pdb_url = symbols.symbol_urls("https://msdl.example", CV)[0]

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == pdb_url:
            return httpx.Response(302, headers={"location": "https://cdn.blob.example/pdb/abc"})
        if request.url.host == "cdn.blob.example":
            raise httpx.ProxyError("403 Forbidden", request=request)
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)
    result = await symbols.resolve(pool, CV, tmp_path, client)
    assert isinstance(result, symbols.Unresolved)
    (name, status, error) = pool.statuses[0]
    assert (name, status) == ("Microsoft", "blocked")
    assert "add cdn.blob.example to EGRESS_PROXY_SYMBOLS_ALLOW" in error
    assert result.tried == [("Microsoft", "blocked", error)]


@pytest.mark.asyncio
@pytest.mark.parametrize("configured", ["", "   ", "[]"])
async def test_an_empty_setting_seeds_no_store(configured):
    """No hidden default: an empty SYMBOL_STORES (or an empty list) adds nothing, Microsoft's store included."""
    pool = FakePool()
    assert await symbols.seed_stores(pool, configured) == 0 and pool.inserted == []


@pytest.mark.asyncio
async def test_the_unset_variable_seeds_the_settings_default_microsoft_enabled(monkeypatch):
    """The code default is env.example's value (Microsoft's public store, enabled)."""
    monkeypatch.delenv("SYMBOL_STORES", raising=False)
    pool = FakePool()
    assert await symbols.seed_stores(pool) == 1
    assert pool.inserted == [("Microsoft", "https://msdl.microsoft.com/download/symbols", True, 10, "none", None)]


@pytest.mark.asyncio
async def test_a_disabled_default_store_stays_disabled(monkeypatch):
    monkeypatch.delenv("SYMBOL_STORES", raising=False)
    pool = FakePool([row("Microsoft", "https://msdl.microsoft.com/download/symbols", enabled=False)])
    assert await symbols.seed_stores(pool) == 0
    assert next(r for r in pool.rows if r["name"] == "Microsoft")["enabled"] is False
