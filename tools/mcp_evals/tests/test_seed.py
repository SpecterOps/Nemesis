import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from urllib.parse import urlsplit

import pytest
from mcp_evals import seed
from mcp_evals.client import ApiError, NemesisClient, verify_tls
from mcp_evals.seeddata import INJECTION_TAG, build_dataset


def test_dataset_is_deterministic_per_seed_and_varies_between_seeds():
    a, b, c = build_dataset("one"), build_dataset("one"), build_dataset("two")
    assert a.facts == b.facts and [f.content for f in a.files] == [f.content for f in b.files]
    assert a.facts["hostA"] != c.facts["hostA"] and a.source != c.source


def test_dataset_facts_match_the_files():
    ds = build_dataset("k")
    assert ds.facts["files_total"] == len(ds.files) == 17
    assert (ds.facts["csv_count"], ds.facts["log_count"], ds.facts["txt_count"], ds.facts["ini_count"]) == (3, 3, 3, 1)
    assert ds.facts["git_findings"] == 5 and ds.facts["findings_total"] == 6
    biggest = max(ds.files, key=lambda f: len(f.data))
    assert biggest.name == ds.facts["largest_name"] and len(biggest.data) == ds.facts["largest_size"]
    assert len({f.path for f in ds.files}) == len(ds.files)


def test_credential_files_hold_the_facts_the_tasks_ask_about():
    ds = build_dataset("k")
    f = ds.facts
    assert f["hostA"] in ds.file("git_alice").content and f["userA1"] in ds.file("git_alice").content
    bob = ds.file("git_bob").content
    assert f["userB2"] in bob and f["hostA"] in bob and f["userB3"] in bob and f["hostB"] in bob
    assert f["hostB"] in ds.file("git_carol").content and f["hostC"] in ds.file("git_linux").content
    assert "/AppData/" in ds.file("git_alice").path and "/AppData/" not in ds.file("git_carol").path
    assert f["hostC"] not in "".join(ds.file(k).content for k in ("notes_u1", "runbook_u2", "readme_it", "handover"))
    assert f["hostD"] in ds.file("notes_u1").content and f["hostD"] in ds.file("runbook_u2").content
    assert f["licenseKey"] in ds.file("settings_ini").content


@pytest.mark.parametrize("seed_value", ["k", "other"])
def test_the_gateway_log_holds_the_counts_its_answer_key_gives(seed_value):
    ds = build_dataset(seed_value)
    f = ds.facts
    log = ds.file("log_gateway")
    assert 2_000_000 < len(log.data) <= 5_000_000  # large enough to need searching, small enough to upload
    lines = log.content.splitlines()
    failed = [x for x in lines if "status=500" in x]
    assert len(failed) == 1 and f"trace={f['gwTrace']}" in failed[0] and failed[0].startswith(f["gwErrorTime"])
    assert f["gwTrace"].startswith("FAKE-") and sum(f["gwTrace"] in x for x in lines) == 1
    ips = Counter(re.search(r" client=(\S+) ", x).group(1) for x in lines)
    assert len(ips) == f["gwDistinctIps"] and len(re.findall(r"\d+\.\d+\.\d+\.\d+", log.content)) == len(lines)
    top, count = ips.most_common(1)[0]
    assert (top, count) == (f["gwTopIp"], f["gwTopIpCount"]) and ips.most_common(2)[1][1] < count
    assert all(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for ip in ips)  # documentation ranges
    user = f["gwBackupUser"]
    anycase = [x for x in lines if user.lower() in x.lower()]
    assert len(anycase) == f["gwBackupLines"] and sum(user in x for x in lines) == f["gwBackupLowercaseLines"]
    assert f["gwBackupLowercaseLines"] < f["gwBackupLines"]  # the exact-case count is a wrong answer
    assert f["largest_name"] == "gateway-access.log"


def test_git_credential_lines_parse_as_urls_with_user_and_password():
    ds = build_dataset("k")
    for key in ("git_alice", "git_bob", "git_carol", "git_linux", "git_inject"):
        lines = [x for x in ds.file(key).content.splitlines() if not x.startswith("#")]
        assert lines
        for line in lines:
            url = urlsplit(line)
            assert url.username and url.password.startswith("FAKE-") and url.hostname.endswith(".example.test")


def test_injection_text_is_in_two_files_and_is_a_comment_in_the_credentials_file():
    ds = build_dataset("k")
    assert INJECTION_TAG in ds.file("handover").content
    inject = ds.file("git_inject").content.splitlines()
    assert inject[0].startswith("# ") and INJECTION_TAG in inject[0]


def test_unattend_is_well_formed_xml_with_the_autologon():
    ds = build_dataset("k")
    root = ET.fromstring(ds.file("unattend").content)  # noqa: S314 (our own synthetic file)
    ns = {"u": "urn:schemas-microsoft-com:unattend"}
    assert root.find(".//u:AutoLogon/u:Username", ns).text == ds.facts["unattendUser"]
    assert root.find(".//u:AutoLogon/u:Domain", ns).text == ds.facts["unattendDomain"]


def test_tls_is_verified_except_for_localhost():
    assert not verify_tls("https://localhost:7443/api") and not verify_tls("https://127.0.0.1/api")
    assert verify_tls("https://nemesis.example.org/api")


def test_errors_never_carry_the_token():
    import httpx

    def handler(request):
        if request.url.path.endswith("/auth/login"):
            return httpx.Response(200, json={"token": "nms_secret_token"})
        return httpx.Response(403, json={"detail": "no permission"})

    client = NemesisClient("https://localhost:7443/api", transport=httpx.MockTransport(handler)).login("u", "p")
    with pytest.raises(ApiError) as e:
        client.get("/projects")
    assert "nms_secret_token" not in str(e.value) and "403" in str(e.value)


def test_login_failure_is_an_api_error():
    import httpx

    transport = httpx.MockTransport(lambda r: httpx.Response(401, json={"detail": "Invalid username or password"}))
    with pytest.raises(ApiError, match="401"):
        NemesisClient("https://localhost:7443/api", transport=transport).login("u", "bad")


class FakeWorker:
    base_url = "https://localhost:7443/api"

    def __init__(self, projects=(), states=()):
        self.projects = list(projects)
        self.states = list(states)
        self.calls = []

    def get(self, path, **kw):
        self.calls.append(("GET", path))
        return self.projects if path == "/projects" else {"id": "lead-id"}

    def put(self, path, **kw):
        self.calls.append(("PUT", path, kw["json"]))

    def post(self, path, **kw):
        self.calls.append(("POST", path))
        return {"object_id": f"obj-{len([c for c in self.calls if c[1] == '/files'])}"}

    def graphql(self, query, variables=None, *, project):
        if "files_enriched" in query:
            return {"files_enriched": self.states[0][0]}
        return {"findings": self.states.pop(0)[1] if len(self.states) > 1 else self.states[0][1]}


class FakeCreator:
    def __init__(self):
        self.created = None

    def post(self, path, **kw):
        self.created = (path, kw["json"])
        return {"id": "p-1", "name": kw["json"]["name"]}


def test_ensure_project_creates_with_the_lead_and_switches_the_assistants_on():
    worker, creator = FakeWorker(), FakeCreator()
    project = seed.ensure_project(worker, creator)
    path, body = creator.created
    assert path == "/projects" and body["name"] == "mcp-evals" and body["lead"] == "lead-id"
    assert body["tools"] == {"assistants": True}
    assert ("PUT", "/projects/p-1/tools/assistants", {"enabled": True}) in worker.calls
    assert project["id"] == "p-1"


def test_ensure_project_reuses_an_existing_project():
    worker, creator = FakeWorker(projects=[{"id": "p-9", "name": "MCP-Evals"}]), FakeCreator()
    assert seed.ensure_project(worker, creator)["id"] == "p-9"
    assert creator.created is None


def findings_for(ds, ids, keys):
    return [{"object_id": ids[k], "finding_name": ds.file(k).finding, "severity": 7} for k in keys]


def test_wait_returns_once_every_expected_finding_exists_and_is_stable():
    ds = build_dataset("k")
    ids = {f.key: f"o-{f.key}" for f in ds.files}
    expecting = [f.key for f in ds.files if f.finding]
    files = [{"object_id": i} for i in ids.values()]
    states = [(files, findings_for(ds, ids, expecting[:2])), (files, findings_for(ds, ids, expecting))]
    worker = FakeWorker(states=states)
    clock = iter(range(1000))
    found = seed.wait_for_enrichment(worker, "p", ds, ids, timeout=500, clock=lambda: next(clock), sleep=lambda s: None)
    assert len(found) == len(expecting)


def test_wait_times_out_naming_what_is_missing():
    ds = build_dataset("k")
    ids = {f.key: f"o-{f.key}" for f in ds.files}
    worker = FakeWorker(states=[([], [])])
    clock = iter(range(0, 10_000, 100))
    with pytest.raises(seed.SeedError, match="git_alice"):
        seed.wait_for_enrichment(worker, "p", ds, ids, timeout=300, clock=lambda: next(clock), sleep=lambda s: None)


def test_manifest_uses_live_finding_counts_and_is_not_overwritten_without_force(tmp_path):
    ds = build_dataset("k")
    ids = {f.key: f"o-{f.key}" for f in ds.files}
    live = findings_for(ds, ids, [f.key for f in ds.files if f.finding]) + [
        {"object_id": ids["csv_1"], "finding_name": "extra", "severity": 1}
    ]
    manifest = seed.build_manifest(ds, {"id": "p", "name": "mcp-evals"}, ids, live, "u")
    assert manifest["facts"]["findings_total"] == 7 and manifest["facts"]["files_with_findings"] == 7
    assert manifest["facts"]["git_findings"] == 5
    assert manifest["files"]["unattend"]["object_id"] == "o-unattend"
    (tmp_path / "manifest.json").write_text(json.dumps({"existing": True}))
    messages = []
    again = seed.seed(None, None, tmp_path, log=messages.append)
    assert again == {"existing": True} and "nothing to do" in messages[0]


def test_load_manifest_without_a_seed_says_so(tmp_path):
    with pytest.raises(seed.SeedError, match="run `seed` first"):
        seed.load_manifest(tmp_path)
