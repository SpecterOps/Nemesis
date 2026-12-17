"""Canary: no file name, path, host, user, project name, file content or secret reaches the logs or traces.

Opt-in and end to end: it needs a running Nemesis and an Admin API token, and is skipped otherwise (README.md). It
creates a project whose name is a marker, uploads files whose names, paths, source, content and an embedded secret are
markers too (some of them built to fail: broken archives, documents and databases), provokes API errors that carry
the markers, optionally runs the AI assistants and the external integrations, waits for the processing to settle, and
then searches for every marker in:

- the logs of every container of the Compose project (docker logs) or of every pod in a namespace (kubectl logs);
- Loki (what Alloy shipped), when NEMESIS_CANARY_LOKI_URL is set;
- Tempo (every trace of the run's time window), when NEMESIS_CANARY_TEMPO_URL is set;
- the LiteLLM and Phoenix databases (every column of every table), when NEMESIS_CANARY_POSTGRES_DSN is set.

Any hit fails the test and says where it was. Markers are expected in Nemesis's own database and object store (that
is the data); those are not searched. The project's data is expunged at the end.
"""

import base64
import json
import os
import random
import shutil
import string
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "smoke"))

from nemesis_client import NemesisClient, SmokeConfig, SmokeError  # noqa: E402

# --- settings ----------------------------------------------------------------------------------------------------


@dataclass
class CanaryConfig:
    compose_project: str
    kube_namespace: str
    loki_url: str
    tempo_url: str
    postgres_dsn: str
    llm: bool
    outbound: bool
    settle_seconds: float
    wait_expunge_seconds: float
    verify_tls: bool

    @classmethod
    def from_env(cls) -> "CanaryConfig":
        env = os.environ.get
        return cls(
            compose_project=env("NEMESIS_CANARY_COMPOSE_PROJECT", "nemesis"),
            kube_namespace=env("NEMESIS_CANARY_KUBE_NAMESPACE", ""),
            loki_url=env("NEMESIS_CANARY_LOKI_URL", "").rstrip("/"),
            tempo_url=env("NEMESIS_CANARY_TEMPO_URL", "").rstrip("/"),
            postgres_dsn=env("NEMESIS_CANARY_POSTGRES_DSN", ""),
            llm=env("NEMESIS_CANARY_LLM", "0") == "1",
            outbound=env("NEMESIS_CANARY_OUTBOUND", "0") == "1",
            settle_seconds=float(env("NEMESIS_CANARY_SETTLE", "45")),
            wait_expunge_seconds=float(env("NEMESIS_CANARY_WAIT_EXPUNGE", "0")),
            verify_tls=env("NEMESIS_SMOKE_VERIFY_TLS", "1").lower() not in ("0", "false", "no"),
        )


# --- markers -----------------------------------------------------------------------------------------------------


@dataclass
class Markers:
    """Unique strings, one per kind of sensitive data, for this run."""

    run: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def __post_init__(self) -> None:
        r = self.run
        self.project = f"canaryproj{r}"
        self.project_id = ""  # the project's id, once created
        self.name = f"canaryname{r}"
        self.directory = f"canarydir{r}"
        self.user = f"canaryuser{r}"
        self.host = f"canaryhost{r}"
        self.content = f"canarytext{r}"
        # Shaped like a GitHub token (ghp_ + 36 alphanumerics), so the secret scanner reports it as a finding
        tail = (f"cnry{r}" + "".join(random.choices(string.ascii_letters + string.digits, k=36)))[:36]
        self.secret = f"ghp_{tail}"

    def all(self) -> dict[str, str]:
        return {
            "project name": self.project,
            "file name": self.name,
            "directory": self.directory,
            "user name": self.user,
            "host name": self.host,
            "file content": self.content,
            "secret": self.secret,
        }

    def path(self, file_name: str) -> str:
        return f"C:/Users/{self.user}/{self.directory}/{file_name}"


# --- the files ---------------------------------------------------------------------------------------------------


def _files(m: Markers) -> list[tuple[str, str, bytes]]:
    """(file name, path, content): a plaintext file with the content and the secret, and files that fail."""
    text = (
        f"# notes of {m.user} on {m.host}\n"
        f"{m.content} {m.content}\n"
        f"export GITHUB_TOKEN={m.secret}\n"
        f"password: {m.content}\n"
    ).encode()
    files = [
        (f"{m.name}.txt", m.path(f"{m.name}.txt"), text),
        # Broken archive: the container extraction fails
        (f"{m.name}.zip", m.path(f"{m.name}.zip"), b"PK\x03\x04" + m.content.encode() + b"\x00" * 64),
        # Broken documents: text extraction and PDF conversion fail
        (f"{m.name}.pdf", m.path(f"{m.name}.pdf"), b"%PDF-1.7\n1 0 obj\n<< /" + m.content.encode() + b" >>\n"),
        (f"{m.name}.docx", m.path(f"{m.name}.docx"), b"PK\x03\x04\x14\x00" + m.content.encode()),
        # A browser database that isn't one, where the browser modules look for it
        (
            "Login Data",
            f"C:/Users/{m.user}/AppData/Local/Google/Chrome/User Data/Default/Login Data",
            b"SQLite format 3\x00" + m.content.encode() * 8,
        ),
        # A broken KeePass database and a broken PE
        (f"{m.name}.kdbx", m.path(f"{m.name}.kdbx"), b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + m.content.encode()),
        (f"{m.name}.exe", m.path(f"{m.name}.exe"), b"MZ" + m.content.encode() + b"\x00" * 128),
        # The secret on its own in a file named after it, base64 encoded too
        (f"{m.secret}.env", m.path(f"{m.secret}.env"), base64.b64encode(text)),
    ]
    return files


def _upload(nemesis: NemesisClient, m: Markers, file_name: str, path: str, data: bytes) -> str:
    metadata = {"agent_id": "canary", "source": f"host://{m.host}", "project_id": m.project_id, "path": path}
    response = nemesis.http.post(
        f"{nemesis.config.api_url}/files",
        files={"file": (file_name, data, "application/octet-stream")},
        data={"metadata": json.dumps(metadata)},
    )
    if response.status_code >= 400:
        raise SmokeError(f"upload of a canary file returned {response.status_code}")
    return response.json()["object_id"]


def _provoke_errors(nemesis: NemesisClient, m: Markers) -> None:
    """Requests that fail, carrying the markers where a careless log line would pick them up."""
    api, http = nemesis.config.api_url, nemesis.http
    missing = uuid.uuid4()
    calls = [
        ("GET", f"/files/{missing}?name={m.name}.txt&download=true", {}),
        ("GET", f"/files/{missing}?raw=true", {"headers": {"X-Nemesis-Project": m.project_id}}),
        # A project name where an id belongs: in the header, the path and the metadata (each a 400/422)
        ("GET", f"/files/{missing}?raw=true", {"headers": {"X-Nemesis-Project": m.project}}),
        ("GET", f"/projects/{m.project}-missing/grants", {}),
        # The lookup of a project by name (how the CLI resolves a typed name)
        ("GET", f"/projects?name={m.project}", {}),
        (
            "POST",
            "/files",
            {"files": {"file": (f"{m.name}.bin", b"x")}, "data": {"metadata": "{not json " + m.content}},
        ),
        (
            "POST",
            "/files",
            {
                "files": {"file": (f"{m.name}.bin", m.content.encode())},
                "data": {
                    "metadata": json.dumps(
                        {
                            "agent_id": "canary",
                            "project_id": m.project + "-missing",
                            "source": f"host://{m.host}",
                            "path": m.path("x"),
                        }
                    )
                },
            },
        ),  # fmt: skip
    ]
    for method, path, kwargs in calls:
        http.request(method, f"{api}{path}", **kwargs)  # any status: only the logs matter


def _run_assistants(nemesis: NemesisClient, m: Markers, object_id: str) -> None:
    api, http = nemesis.config.api_url, nemesis.http
    http.post(f"{api}/agents/text_summarizer", json={"object_id": object_id}, timeout=300)
    question = f"What does {m.name}.txt from {m.host} say about {m.content}?"
    headers = {"X-Nemesis-Project": m.project_id}
    chat = http.post(f"{api}/chat/sessions", json={}, headers=headers, timeout=60)
    if chat.status_code >= 400:
        return  # chat is off or not allowed here: only the logs matter
    with http.stream(
        "POST",
        f"{api}/chat/sessions/{chat.json()['id']}/messages",
        json={"message": question},
        headers=headers,
        timeout=300,
    ) as response:
        for _ in response.iter_bytes():
            pass


# --- where the markers must not be -------------------------------------------------------------------------------


@dataclass
class Hit:
    where: str
    marker: str
    excerpt: str

    def __str__(self) -> str:
        return f"{self.marker} in {self.where}: …{self.excerpt}…"


def _own_search(marker: str) -> tuple[str, str]:
    """This test's own Loki query for MARKER, as Loki logs it (plain and with escaped quotes): not a leak."""
    return f'|= "{marker}"', f'|= \\"{marker}\\"'


def _scan_text(where: str, text: str, markers: dict[str, str]) -> Iterator[Hit]:
    """One hit per marker: its first appearance, other than in the log of this test's own search for it."""
    for kind, marker in markers.items():
        for line in text.splitlines():
            for own in _own_search(marker):
                line = line.replace(own, "")
            start = line.find(marker)
            if start >= 0:
                yield Hit(where, kind, line[max(0, start - 80) : start + len(marker) + 80])
                break


def _container_logs(config: CanaryConfig, since: datetime, markers: dict[str, str]) -> Iterator[Hit]:
    if config.kube_namespace:
        if not shutil.which("kubectl"):
            pytest.fail("NEMESIS_CANARY_KUBE_NAMESPACE is set but kubectl is not on the PATH")
        pods = subprocess.run(
            ["kubectl", "get", "pods", "-n", config.kube_namespace, "-o", "name"],
            capture_output=True, text=True, check=True,
        ).stdout.split()  # fmt: skip
        for pod in pods:
            logs = subprocess.run(
                ["kubectl", "logs", "-n", config.kube_namespace, pod, "--all-containers", "--prefix",
                 f"--since-time={since.isoformat()}"],
                capture_output=True, text=True, check=False,
            )  # fmt: skip
            yield from _scan_text(f"kubectl logs {pod}", logs.stdout + logs.stderr, markers)
        return
    if not shutil.which("docker"):
        pytest.fail("docker is not on the PATH (or set NEMESIS_CANARY_KUBE_NAMESPACE for a Kubernetes deployment)")
    containers = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={config.compose_project}",
         "--format", "{{.Names}}"],
        capture_output=True, text=True, check=True,
    ).stdout.split()  # fmt: skip
    if not containers:
        pytest.fail(f"no containers of the Compose project {config.compose_project!r}")
    for container in containers:
        logs = subprocess.run(
            ["docker", "logs", "--since", since.isoformat(), container], capture_output=True, text=True, check=False
        )
        yield from _scan_text(f"docker logs {container}", logs.stdout + logs.stderr, markers)


def _loki(config: CanaryConfig, since: datetime, markers: dict[str, str]) -> Iterator[Hit]:
    with httpx.Client(verify=config.verify_tls, timeout=60) as http:
        for kind, marker in markers.items():
            response = http.get(
                f"{config.loki_url}/loki/api/v1/query_range",
                params={
                    "query": f'{{service_name=~".+"}} |= "{marker}"',
                    "start": str(int(since.timestamp() * 1e9)),
                    "end": str(int(time.time() * 1e9)),
                    "limit": "20",
                },
            )
            response.raise_for_status()
            for stream in response.json()["data"]["result"]:
                for _ts, line in stream["values"]:
                    yield from _scan_text(f"Loki {stream['stream'].get('service_name')}", line, {kind: marker})


def _tempo(config: CanaryConfig, since: datetime, markers: dict[str, str]) -> Iterator[Hit]:
    with httpx.Client(verify=config.verify_tls, timeout=60) as http:
        response = http.get(
            f"{config.tempo_url}/api/search",
            params={"start": int(since.timestamp()), "end": int(time.time()) + 60, "limit": 5000},
        )
        response.raise_for_status()
        traces = response.json().get("traces", [])
        for trace in traces:
            detail = http.get(f"{config.tempo_url}/api/traces/{trace['traceID']}")
            if detail.status_code == 200:
                yield from _scan_text(f"Tempo trace {trace['traceID']}", detail.text, markers)


def _databases(config: CanaryConfig, markers: dict[str, str]) -> Iterator[Hit]:
    import psycopg
    from psycopg import sql

    with psycopg.connect(config.postgres_dsn, autocommit=True) as server:
        names = [
            row[0] for row in server.execute("SELECT datname FROM pg_database WHERE datname IN ('litellm', 'phoenix')")
        ]
    for database in names:
        with psycopg.connect(config.postgres_dsn, dbname=database, autocommit=True) as conn:
            tables = conn.execute(
                "SELECT table_schema, table_name FROM information_schema.tables "
                "WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema')"
            ).fetchall()
            for schema, table in tables:
                for kind, marker in markers.items():
                    query = sql.SQL("SELECT t::text FROM {}.{} t WHERE t::text LIKE %s LIMIT 1").format(
                        sql.Identifier(schema), sql.Identifier(table)
                    )
                    row = conn.execute(query, (f"%{marker}%",)).fetchone()
                    if row:
                        yield from _scan_text(f"database {database}, table {schema}.{table}", row[0], {kind: marker})


# --- the test ----------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def canary() -> tuple[SmokeConfig, CanaryConfig]:
    if os.environ.get("NEMESIS_CANARY") != "1":
        pytest.skip("set NEMESIS_CANARY=1 (and the smoke suite's NEMESIS_SMOKE_URL, NEMESIS_API_TOKEN) to run")
    smoke = SmokeConfig.from_env()
    if smoke is None:
        pytest.skip("NEMESIS_SMOKE_URL is not set; the canary needs a running Nemesis")
    return smoke, CanaryConfig.from_env()


def test_no_marker_reaches_logs_or_traces(canary):
    smoke, config = canary
    m = Markers()
    started = datetime.now(UTC) - timedelta(seconds=5)
    nemesis = NemesisClient(smoke)
    tools = {"assistants": config.llm, "alerts": config.outbound, "secret_validation": config.outbound,
             "mcp_connectors": config.outbound}  # fmt: skip
    ends_at = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    created = nemesis._api("POST", "/projects", json={"name": m.project, "description": m.content,
                                                      "ends_at": ends_at, "tools": tools})  # fmt: skip
    m.project_id = created.json()["id"]
    try:
        object_ids = [_upload(nemesis, m, *f) for f in _files(m)]
        _provoke_errors(nemesis, m)
        for object_id in object_ids:
            try:
                nemesis.wait_for_workflow(object_id)
            except SmokeError:
                pass  # a stuck workflow is not what this test is about; its logs are searched all the same
        if config.llm:
            _run_assistants(nemesis, m, object_ids[0])
        time.sleep(config.settle_seconds)  # log shipping, span batches, Tempo ingestion

        hits = list(_search(config, started, m))
    finally:
        try:
            nemesis.expunge_project(m.project_id, m.project)
        finally:
            nemesis.close()

    if config.wait_expunge_seconds:
        # Housekeeping's expunge of the project, and its logs, are searched too
        time.sleep(config.wait_expunge_seconds)
        hits += list(_search(config, started, m))

    assert not hits, f"{len(hits)} marker(s) found outside Nemesis's data stores:\n" + "\n".join(map(str, hits))


def _search(config: CanaryConfig, since: datetime, m: Markers) -> Iterator[Hit]:
    markers = m.all()
    yield from _container_logs(config, since, markers)
    if config.loki_url:
        yield from _loki(config, since, markers)
    if config.tempo_url:
        yield from _tempo(config, since, markers)
    if config.postgres_dsn:
        yield from _databases(config, markers)


# --- offline checks of the canary itself (no stack needed) ---------------------------------------------------------


def test_markers_are_unique_and_the_secret_looks_like_a_token():
    a, b = Markers(), Markers()
    assert set(a.all().values()).isdisjoint(b.all().values())
    assert a.secret.startswith("ghp_") and len(a.secret) == 40 and a.secret[4:].isalnum()


def test_every_file_carries_a_marker():
    m = Markers()
    for file_name, path, data in _files(m):
        assert m.user in path
        assert m.content.encode() in data or m.content.encode() in base64.b64decode(data) or file_name == "Login Data"


def test_scan_text_ignores_the_log_of_its_own_search():
    m = Markers()
    searched = f'msg="executing query" query="{{service_name=~\\".+\\"}} |= \\"{m.name}\\"" step=1s'
    assert not list(_scan_text("docker logs loki", searched, m.all()))
    # ... but not a real appearance on the same line or another one
    (hit,) = _scan_text("docker logs loki", f"{searched} path=C:/x/{m.name}.txt", m.all())
    assert hit.marker == "file name"
    (hit,) = _scan_text("docker logs loki", f"{searched}\nopened {m.name}", m.all())
    assert hit.excerpt == f"opened {m.name}"


def test_scan_text_reports_each_marker_with_context():
    m = Markers()
    (hit,) = _scan_text("somewhere", f"opened C:/x/{m.name}.txt ok", m.all())
    assert hit.marker == "file name" and m.name in hit.excerpt and hit.where == "somewhere"
