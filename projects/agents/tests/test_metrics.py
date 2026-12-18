"""The agent run metrics (agents/metrics.py) without a database: the counter's labels, the gauges from a fake
connection, the /metrics route, and the Grafana dashboard that reads them."""

import json
import re
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import agents.main as agents_main
import pytest
from agents import metrics
from agents.settings import RuntimeSettings
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY, generate_latest

REPO = Path(__file__).resolve().parents[3]
FORBIDDEN_LABELS = {"run_id", "id", "user", "user_id", "project", "project_id", "object_id", "finding_id", "username"}


def finished(agent, outcome, trigger_type="manual", failure_class="none") -> float:
    return (
        REGISTRY.get_sample_value(
            "nemesis_agent_runs_finished_total",
            {"agent": agent, "outcome": outcome, "trigger_type": trigger_type, "failure_class": failure_class},
        )
        or 0.0
    )


def gauge(name, **labels):
    return REGISTRY.get_sample_value(name, labels)


class FakeConn:
    """A connection answering the snapshot query with ROWS and the global pause's row with SWITCH."""

    def __init__(self, rows, switch=None, fail=False, waiting=()):
        self.rows, self.switch, self.fail, self.waiting = rows, switch, fail, list(waiting)

    async def execute(self, query, *args):
        if self.fail:
            raise ConnectionError("down")
        if "waiting_action_counts" in query:
            rows = self.waiting
        else:
            rows = self.rows if "FROM agent_definitions" in query else ([self.switch] if self.switch else [])
        return SimpleNamespace(
            fetchall=AsyncMock(return_value=rows), fetchone=AsyncMock(return_value=rows[0] if rows else None)
        )


def connecting(conn):
    @asynccontextmanager
    async def connect():
        yield conn

    return connect


# --- the counter ---


@pytest.mark.parametrize("status", ["succeeded", "failed", "cancelled", "budget_exceeded", "skipped"])
def test_each_outcome_is_counted_under_its_own_label(status):
    agent = f"counter-{status}"
    before = finished(agent, status)
    metrics.record_finished(agent, status, "finding")
    metrics.record_finished(agent, status, "finding")
    assert finished(agent, status, "finding") == before + 2


def test_a_failed_run_carries_its_failure_class_and_others_none():
    metrics.record_finished("counter-class", "failed", "file", "transient")
    metrics.record_finished("counter-class", "succeeded", "file")
    assert finished("counter-class", "failed", "file", "transient") == 1
    assert finished("counter-class", "succeeded", "file", "none") == 1


def test_chat_and_test_runs_are_labelled_by_trigger_type_not_dropped():
    metrics.record_finished("counter-trig", "succeeded", "chat")
    metrics.record_finished("counter-trig", "failed", "test", "model")
    assert finished("counter-trig", "succeeded", "chat") == 1
    assert finished("counter-trig", "failed", "test", "model") == 1


def test_a_stray_value_cannot_grow_the_series():
    metrics.record_finished("counter-stray", "weird-status", "weird-trigger", "weird-kind")
    assert finished("counter-stray", "other", "other", "other") == 1


def test_recording_never_raises():
    metrics.record_finished(None, None, None)  # ty: ignore[invalid-argument-type]  # a bad call must not fail a run


# --- the gauges ---


SETTINGS = RuntimeSettings(agent_worker_id="w")


@pytest.mark.asyncio
async def test_the_gauges_come_from_one_grouped_query_with_zeros_for_idle_agents():
    rows = [("alpha", None, 3, 1), ("beta", None, 0, 0), ("gamma", "Paused after 3 failed runs in a row", 5, 0)]
    await metrics.refresh(connecting(FakeConn(rows)), SETTINGS, force=True)
    assert gauge("nemesis_agent_runs_queued", agent="alpha") == 3
    assert gauge("nemesis_agent_runs_running", agent="alpha") == 1
    assert gauge("nemesis_agent_runs_queued", agent="beta") == 0
    assert gauge("nemesis_agent_paused", agent="alpha") == 0
    assert gauge("nemesis_agent_paused", agent="gamma") == 1
    assert gauge("nemesis_agent_paused_info", agent="gamma", reason="breaker") == 1
    assert gauge("nemesis_agent_paused_info", agent="alpha", reason="breaker") is None
    assert gauge("nemesis_agents_globally_paused") == 0


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("Paused after 3 failed runs in a row", "breaker"),
        ("Budget spent: $1.00 of $1.00 per 1d", "budget"),
        ("Budget spent: LiteLLM refused a request", "budget"),
        ("Paused while I fix the prompt", "manual"),
    ],
)
def test_a_pause_reason_is_one_of_three_classes(text, reason):
    assert metrics.pause_reason_class(text) == reason


@pytest.mark.asyncio
async def test_a_removed_agent_or_a_resumed_one_leaves_no_stale_series():
    await metrics.refresh(connecting(FakeConn([("gone", "Budget spent: x", 1, 1)])), SETTINGS, force=True)
    assert gauge("nemesis_agent_paused_info", agent="gone", reason="budget") == 1
    await metrics.refresh(connecting(FakeConn([("other", None, 0, 0)])), SETTINGS, force=True)
    assert gauge("nemesis_agent_runs_queued", agent="gone") is None
    assert gauge("nemesis_agent_paused_info", agent="gone", reason="budget") is None


@pytest.mark.asyncio
async def test_the_global_pause_switch_sets_its_gauge():
    await metrics.refresh(connecting(FakeConn([], switch=(True, "freeze", "me", None))), SETTINGS, force=True)
    assert gauge("nemesis_agents_globally_paused") == 1
    await metrics.refresh(
        connecting(FakeConn([])), RuntimeSettings(agent_worker_id="w", agents_paused=True), force=True
    )
    assert gauge("nemesis_agents_globally_paused") == 1


@pytest.mark.asyncio
async def test_a_failed_read_keeps_the_last_values_and_does_not_raise():
    await metrics.refresh(connecting(FakeConn([("keep", None, 7, 0)])), SETTINGS, force=True)
    await metrics.refresh(connecting(FakeConn([], fail=True)), SETTINGS, force=True)
    assert gauge("nemesis_agent_runs_queued", agent="keep") == 7


@pytest.mark.asyncio
async def test_a_scrape_within_the_refresh_window_does_not_query_again():
    await metrics.refresh(connecting(FakeConn([("first", None, 1, 0)])), SETTINGS, force=True)
    await metrics.refresh(connecting(FakeConn([("second", None, 2, 0)])), SETTINGS)
    assert gauge("nemesis_agent_runs_queued", agent="first") == 1
    assert gauge("nemesis_agent_runs_queued", agent="second") is None


@pytest.mark.asyncio
async def test_an_agent_at_the_approval_cap_is_reported_held_and_one_below_it_or_undefined_is_not():
    waiting = [("cap-agent", SETTINGS.mcp_max_pending_actions), ("below", SETTINGS.mcp_max_pending_actions - 1)]
    waiting.append(("deleted-agent", 10_000))
    rows = [("cap-agent", None, 0, 0), ("below", None, 0, 0)]
    await metrics.refresh(connecting(FakeConn(rows, waiting=waiting)), SETTINGS, force=True)
    assert gauge("nemesis_agent_paused_info", agent="cap-agent", reason="approval_queue") == 1
    assert gauge("nemesis_agent_paused_info", agent="below", reason="approval_queue") is None
    assert gauge("nemesis_agent_paused_info", agent="deleted-agent", reason="approval_queue") is None
    assert gauge("nemesis_agent_paused", agent="cap-agent") == 0  # held is not paused


# --- the route ---


def test_metrics_route_serves_the_names_without_a_token_and_no_id_labels(monkeypatch):
    runtime = SimpleNamespace(connect=connecting(FakeConn([("route-agent", None, 2, 1)])), settings=SETTINGS)
    monkeypatch.setattr(agents_main, "runtime", runtime)
    metrics.record_finished("route-agent", "succeeded", "manual")
    monkeypatch.setattr(metrics, "_REFRESHED_AT", 0.0)
    response = TestClient(agents_main.app).get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    body = response.text
    for name in (
        "nemesis_agent_runs_queued",
        "nemesis_agent_runs_running",
        "nemesis_agent_paused",
        "nemesis_agents_globally_paused",
        "nemesis_agent_runs_finished_total",
    ):
        assert name in body
    assert 'nemesis_agent_runs_queued{agent="route-agent"} 2.0' in body


def test_metrics_route_answers_before_the_runtime_is_up(monkeypatch):
    monkeypatch.setattr(agents_main, "runtime", None)
    assert TestClient(agents_main.app).get("/metrics").status_code == 200


def test_no_agent_metric_has_an_id_label():
    seen = set()
    for family in REGISTRY.collect():
        if family.name.startswith("nemesis_agent"):
            for sample in family.samples:
                seen |= set(sample.labels)
    assert seen and not seen & FORBIDDEN_LABELS
    assert seen <= {"agent", "outcome", "trigger_type", "failure_class", "reason"}
    assert "nemesis_agent_runs_finished_total" in generate_latest().decode()


# --- the dashboard ---

DASHBOARDS = [
    REPO / "infra/grafana/provisioning/dashboards/agents.json",
    REPO / "k8s/helm/nemesis/files/grafana-dashboards/agents.json",
]


def test_the_two_dashboard_copies_are_identical():
    assert DASHBOARDS[0].read_text() == DASHBOARDS[1].read_text()


def test_the_dashboard_reads_only_metrics_the_service_exports():
    dashboard = json.loads(DASHBOARDS[0].read_text())
    exported = {f.name for f in REGISTRY.collect()} | {"nemesis_agent_runs_finished_total"}
    used = set()
    for panel in dashboard["panels"]:
        for target in panel["targets"]:
            used |= set(re.findall(r"nemesis_agent\w*", target["expr"]))
    used |= set(re.findall(r"nemesis_agent\w*", dashboard["templating"]["list"][0]["definition"]))
    assert used
    assert {u.removesuffix("_total") for u in used} <= {e.removesuffix("_total") for e in exported}
    assert dashboard["uid"] == "nemesis-agents"


def test_prometheus_scrapes_the_agents_app_port():
    config = (REPO / "infra/prometheus/prometheus.yml").read_text()
    assert "job_name: 'nemesis-agents'" in config and "'agents:8000'" in config
