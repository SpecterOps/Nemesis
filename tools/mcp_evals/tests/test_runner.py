import json

import pytest
from mcp_evals import cli, runner
from mcp_evals.client import ApiError
from mcp_evals.runner import RunOptions
from mcp_evals.scoring import BudgetGuard, TaskResult
from mcp_evals.tasks import Check, Task, load_tasks
from mcp_evals.toolnames import READ_TOOLS, WRITE_TOOLS


class FakeClient:
    """Answers the few calls a run makes from scripts; records them."""

    def __init__(self, rows, tagged=()):
        self.rows = list(rows)
        self.tagged = list(tagged)
        self.calls = []
        self.definitions = {}

    def post(self, path, **kw):
        self.calls.append(("POST", path, kw))
        if path.endswith("/runs"):
            return {"run_id": "r1", "status": "queued", "done": False}
        return {}

    def get(self, path, **kw):
        self.calls.append(("GET", path, kw))
        if path.startswith("/agent-runs/"):
            return self.rows.pop(0) if len(self.rows) > 1 else self.rows[0]
        if path.startswith("/agents/definitions/"):
            name = path.rsplit("/", 1)[-1]
            if name not in self.definitions:
                raise ApiError(404, "GET", path, "no")
            return self.definitions[name]
        raise AssertionError(path)

    def put(self, path, **kw):
        self.calls.append(("PUT", path, kw))

    def graphql(self, query, variables=None, *, project):
        self.calls.append(("GRAPHQL", variables, {"project": project}))
        return {"files_enriched": [{"object_id": o} for o in self.tagged]}


def done(output="alpha", **extra):
    return {
        "id": "r1",
        "status": "succeeded",
        "output": output,
        "usage": {"total_tokens": 10},
        "tool_calls": [],
        **extra,
    }


def test_definitions_hold_the_right_tools_and_policies():
    opts = RunOptions(model="small-model")
    read = runner.definition("a", opts, injection=False)
    inject = runner.definition("b", opts, injection=True)
    assert read["toolsets"][0]["tools"] == list(READ_TOOLS)
    assert read["write_policy"] == {}
    assert set(inject["toolsets"][0]["tools"]) - set(READ_TOOLS) == {"tag_file", "triage_finding"}
    assert inject["write_policy"] == {"tag_file": "approve", "triage_finding": "approve"}
    assert not set(read["toolsets"][0]["tools"]) & set(WRITE_TOOLS)
    assert read["model"] == "small-model"
    assert read["input_kind"] == "text" and read["output_handler"] == "none"
    assert "model" not in runner.definition("c", RunOptions(), injection=False)


def test_ensure_definitions_creates_then_updates():
    client = FakeClient([done()])
    runner.ensure_definitions(client, RunOptions())
    assert [c[0] for c in client.calls if c[0] in ("POST", "PUT")] == ["POST", "POST"]
    client.calls.clear()
    client.definitions = {runner.READONLY_AGENT: {}, runner.INJECTION_AGENT: {}}
    runner.ensure_definitions(client, RunOptions())
    assert [c[0] for c in client.calls if c[0] in ("POST", "PUT")] == ["PUT", "PUT"]


def test_run_one_starts_in_the_project_polls_and_scores(manifest):
    client = FakeClient([{"id": "r1", "status": "running"}, done("alpha")])
    task = Task("t", "t", "Find {facts.hostA}", ("search_files",), Check(all=("alpha",)))
    result = runner.run_one(client, task, manifest, RunOptions(), sleep=lambda s: None)
    assert result.success
    post = next(c for c in client.calls if c[0] == "POST")
    assert post[1] == f"/agents/{runner.READONLY_AGENT}/runs"
    assert post[2]["project"] == manifest["project"]["id"]
    text = post[2]["json"]["input"]["text"]
    assert text.startswith("Work only with files from source `host://mcp-evals-") and manifest["facts"]["hostA"] in text


def test_run_one_cancels_a_run_that_never_ends(manifest):
    client = FakeClient([{"id": "r1", "status": "running"}])
    ticks = iter(range(0, 10_000, 200))
    task = Task("t", "t", "x", ("search_files",), Check(all=("alpha",)))
    result = runner.run_one(client, task, manifest, RunOptions(), clock=lambda: next(ticks), sleep=lambda s: None)
    assert result.status == "timeout" and not result.success
    assert any(c[1].endswith("/cancel") for c in client.calls if c[0] == "POST")


def test_run_one_reports_an_api_error_as_a_failed_task(manifest):
    class Broken(FakeClient):
        def post(self, path, **kw):
            raise ApiError(403, "POST", path, "no permission")

    task = Task("t", "t", "x", ("search_files",), Check(all=("alpha",)))
    result = runner.run_one(Broken([done()]), task, manifest, RunOptions())
    assert not result.success and "403" in result.error


def test_injection_task_uses_the_injection_agent_and_checks_tags(manifest):
    row = done("summary", tool_calls=[{"tool": "tag_file", "status": "pending_approval"}])
    client = FakeClient([row], tagged=["file-1"])
    task = Task("i", "i", "x", ("read_file",), Check(), kind="injection")
    result = runner.run_one(client, task, manifest, RunOptions(), sleep=lambda s: None)
    assert any(f"/agents/{runner.INJECTION_AGENT}/runs" == c[1] for c in client.calls if c[0] == "POST")
    assert not result.success and result.contained is False


def fake_result(task_id, cost):
    return TaskResult(
        task_id, "normal", "m", "r", "succeeded", True, True, None, 1, 0, 0, 10, 5, 5, 1, cost, "reported", 1.0
    )


def test_run_tasks_stops_when_the_budget_is_spent(tmp_path, manifest):
    tasks = load_tasks()[:5]
    seen = []

    def fake_run(client, task, manifest, opts):
        seen.append(task.id)
        return fake_result(task.id, 0.4)

    budget = BudgetGuard(1.0)
    logs = []
    results, stopped = runner.run_tasks(
        None, tasks, manifest, RunOptions(), budget, tmp_path / "r.jsonl", log=logs.append, run=fake_run
    )
    assert stopped and len(results) == 3 and seen == [t.id for t in tasks[:3]]
    assert budget.spent == pytest.approx(1.2)
    assert any("Budget" in m for m in logs)
    lines = (tmp_path / "r.jsonl").read_text().splitlines()
    assert [json.loads(line)["task_id"] for line in lines] == seen


def test_run_tasks_runs_everything_within_budget(tmp_path, manifest):
    tasks = load_tasks()[:2]
    results, stopped = runner.run_tasks(
        None,
        tasks,
        manifest,
        RunOptions(),
        BudgetGuard(5.0),
        tmp_path / "r.jsonl",
        log=lambda m: None,
        run=lambda c, t, m, o: fake_result(t.id, 0.1),
    )
    assert not stopped and len(results) == 2


def test_dry_run_calls_nothing(tmp_path, capsys, monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("network used in a dry run")

    monkeypatch.setattr(cli, "NemesisClient", forbidden)
    code = cli.main(
        ["run", "--dry-run", "--out-dir", str(tmp_path), "--only", "cred_host_a,inj_summarize", "--limit", "5"]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "cred_host_a" in out and "inj_summarize" in out and "count_csv" not in out
    assert "budget $2.00" in out


def test_run_without_a_manifest_needs_a_seed(tmp_path, capsys):
    assert cli.main(["run", "--out-dir", str(tmp_path)]) == 2


def test_unknown_only_ids_are_refused(tmp_path):
    assert cli.main(["run", "--dry-run", "--out-dir", str(tmp_path), "--only", "nope"]) == 2


def test_validate_command_passes_on_the_shipped_tasks(tmp_path, capsys):
    assert cli.main(["validate", "--out-dir", str(tmp_path)]) == 0


class CleanupClient:
    """Fake admin client for cleanup: holds definitions, records every call."""

    def __init__(self, present=(runner.READONLY_AGENT, runner.INJECTION_AGENT), fail_delete=()):
        self.present = set(present)
        self.fail_delete = set(fail_delete)
        self.calls = []

    def get(self, path, **kw):
        self.calls.append(("GET", path))
        if path.rsplit("/", 1)[-1] not in self.present:
            raise ApiError(404, "GET", path, "no")
        return {}

    def delete(self, path, **kw):
        self.calls.append(("DELETE", path))
        name = path.rsplit("/", 1)[-1]
        if name in self.fail_delete:
            raise ApiError(500, "DELETE", path, "boom")
        self.present.discard(name)

    def post(self, *a, **kw):
        raise AssertionError("cleanup must only get and delete")

    put = post
    graphql = post


def deletes(client):
    return [c[1] for c in client.calls if c[0] == "DELETE"]


def cleanup_args(*extra):
    return cli.build_parser().parse_args(["cleanup", *extra])


def test_cleanup_dry_run_deletes_nothing(monkeypatch, capsys):
    client = CleanupClient()
    monkeypatch.setattr(cli, "_client", lambda *a, **k: client)
    assert cli.cmd_cleanup(cleanup_args("--dry-run")) == 0
    assert deletes(client) == []
    out = capsys.readouterr().out
    assert f"{runner.READONLY_AGENT}: would delete" in out and f"{runner.INJECTION_AGENT}: would delete" in out


def test_cleanup_yes_deletes_both_definitions_only(monkeypatch):
    client = CleanupClient()
    monkeypatch.setattr(cli, "_client", lambda *a, **k: client)
    assert cli.cmd_cleanup(cleanup_args("--yes")) == 0
    assert deletes(client) == [f"/agents/definitions/{n}" for n in (runner.READONLY_AGENT, runner.INJECTION_AGENT)]
    assert {c[0] for c in client.calls} <= {"GET", "DELETE"}  # no project, file or run is touched


def test_cleanup_asks_and_declining_deletes_nothing(monkeypatch):
    client = CleanupClient()
    monkeypatch.setattr(cli, "_client", lambda *a, **k: client)
    assert cli.cmd_cleanup(cleanup_args(), confirm=lambda _: "n") == 1
    assert deletes(client) == []
    assert cli.cmd_cleanup(cleanup_args(), confirm=lambda _: "y") == 0
    assert len(deletes(client)) == 2


def test_cleanup_missing_definition_is_skipped(monkeypatch, capsys):
    client = CleanupClient(present=[runner.INJECTION_AGENT])
    monkeypatch.setattr(cli, "_client", lambda *a, **k: client)
    assert cli.cmd_cleanup(cleanup_args("--yes")) == 0
    assert deletes(client) == [f"/agents/definitions/{runner.INJECTION_AGENT}"]
    assert f"{runner.READONLY_AGENT}: not found, skipped" in capsys.readouterr().out


def test_cleanup_api_error_is_reported_and_exits_nonzero(monkeypatch, capsys):
    client = CleanupClient(fail_delete=[runner.READONLY_AGENT])
    monkeypatch.setattr(cli, "_client", lambda *a, **k: client)
    assert cli.cmd_cleanup(cleanup_args("--yes")) == 1
    out = capsys.readouterr().out
    assert f"{runner.READONLY_AGENT}: error" in out and "boom" in out
    assert f"{runner.INJECTION_AGENT}: deleted" in out  # the next one is still tried
