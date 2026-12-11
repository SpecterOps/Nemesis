"""The change stream (GET /data/changes/stream): each look asks as the stream's caller, an event is sent only when
their markers moved, and the stream ends when they are refused."""

import asyncio
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
import web_api.data.change_stream as change_stream
import web_api.data.routes as data_routes
from auth_helpers import make_principal, signed_in_as
from common.auth.deps import caller
from common.projects import DEFAULT_PROJECT_ID
from fastapi import HTTPException
from fastapi.testclient import TestClient
from web_api.auth.deps import authenticator
from web_api.main import app


@pytest.fixture
def hub(monkeypatch):
    """A hub without a database: the test wakes it."""
    hub = change_stream.ChangeHub()
    hub.listening.hears = True
    monkeypatch.setattr(hub, "start", lambda: None)
    monkeypatch.setattr(data_routes, "change_hub", hub)
    monkeypatch.setattr(data_routes, "MIN_SECONDS_BETWEEN_LOOKS", 0.0)
    return hub


def answers(monkeypatch, *results):
    """Each look gets the next of RESULTS (an exception is raised); returns the list of looks made."""
    remaining, looks = list(results), []

    def look(request):
        looks.append(request)
        result = remaining.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(data_routes, "_changes_as_caller_now", look)
    return looks


async def next_event(stream):
    return json.loads((await asyncio.wait_for(anext(stream), 2)).data)


async def woken(hub, stream):
    """The stream's next step after a wake-up, started once it waits."""
    step = asyncio.ensure_future(anext(stream))
    await asyncio.sleep(0.05)
    assert not step.done()
    hub.wake()
    return step


@pytest.mark.asyncio
async def test_the_markers_are_sent_at_once_then_only_when_they_moved(hub, monkeypatch):
    looks = answers(monkeypatch, {"findings": 1}, {"findings": 1}, {"findings": 2})
    stream = data_routes._change_events(SimpleNamespace())
    assert await next_event(stream) == {"findings": 1}
    step = await woken(hub, stream)  # nothing moved for this caller: no event, the stream waits again
    await asyncio.sleep(0.05)
    assert not step.done() and len(looks) == 2
    hub.wake()
    assert json.loads((await asyncio.wait_for(step, 2)).data) == {"findings": 2}
    await stream.aclose()


@pytest.mark.asyncio
async def test_a_wake_up_during_a_look_is_not_missed(hub, monkeypatch):
    counter = iter((1, 2))

    def look(request):
        hub.wake()  # after the stream took its signal, before it waits on it
        return {"findings": next(counter)}

    monkeypatch.setattr(data_routes, "_changes_as_caller_now", look)
    monkeypatch.setattr(asyncio, "to_thread", lambda fn, *args: asyncio.sleep(0, fn(*args)))  # wake() on the loop
    stream = data_routes._change_events(SimpleNamespace())
    assert await next_event(stream) == {"findings": 1}
    assert await next_event(stream) == {"findings": 2}  # without another wake-up
    await stream.aclose()


@pytest.mark.asyncio
async def test_without_wake_ups_the_stream_looks_on_its_timer(hub, monkeypatch):
    hub.listening.hears = False
    monkeypatch.setattr(change_stream, "CHECK_SECONDS_UNHEARD", 0.01)
    answers(monkeypatch, {"findings": 1}, {"findings": 2})
    stream = data_routes._change_events(SimpleNamespace())
    assert await next_event(stream) == {"findings": 1}
    assert await next_event(stream) == {"findings": 2}
    await stream.aclose()


@pytest.mark.parametrize("refusal", [HTTPException(401), HTTPException(403, "project_access_ended"), RuntimeError()])
@pytest.mark.asyncio
async def test_the_stream_ends_when_its_caller_is_refused_or_the_look_fails(hub, monkeypatch, refusal):
    answers(monkeypatch, {"findings": 1}, refusal)
    stream = data_routes._change_events(SimpleNamespace())
    assert await next_event(stream) == {"findings": 1}
    step = await woken(hub, stream)
    with pytest.raises(StopAsyncIteration):
        await asyncio.wait_for(step, 2)


def test_each_look_authenticates_again_and_asks_as_the_caller(monkeypatch):
    seen = []
    monkeypatch.setattr(data_routes, "_read", lambda work: seen.append(caller()) or {"findings": 1})
    request = SimpleNamespace(app=app, state=SimpleNamespace())
    first, second = make_principal(username="first"), make_principal(username="second")
    with signed_in_as(first):
        assert data_routes._changes_as_caller_now(request) == {"findings": 1}
    with signed_in_as(second):  # what the authenticator answers now, not what it answered when the stream opened
        data_routes._changes_as_caller_now(request)
    assert seen == [first, second]


def test_a_look_is_refused_once_the_authenticator_refuses_the_caller(monkeypatch):
    def refuse(request):
        raise HTTPException(status_code=401)

    monkeypatch.setattr(data_routes, "_read", lambda work: pytest.fail("read without a caller"))
    monkeypatch.setitem(app.dependency_overrides, authenticator, refuse)
    with pytest.raises(HTTPException):
        data_routes._changes_as_caller_now(SimpleNamespace(app=app, state=SimpleNamespace()))


@pytest.mark.asyncio
async def test_a_wake_up_reaches_every_waiting_stream():
    hub = change_stream.ChangeHub()
    signal = hub.signal
    waiting = [asyncio.ensure_future(hub.wait(signal)) for _ in range(3)]
    await asyncio.sleep(0)
    hub.wake()
    await asyncio.wait_for(asyncio.gather(*waiting), 1)
    assert hub.signal is not signal and not hub.signal.is_set()


@pytest.mark.asyncio
async def test_a_timestamp_is_written_as_the_plain_route_writes_it(hub, monkeypatch):
    moment = datetime(2026, 12, 11, 19, 4, 30, 950857, tzinfo=UTC)
    answers(monkeypatch, {"files": moment, "findings": None})
    stream = data_routes._change_events(SimpleNamespace())
    event = await asyncio.wait_for(anext(stream), 2)
    with signed_in_as(make_principal()):
        monkeypatch.setattr(data_routes, "_run", lambda fn: asyncio.sleep(0, {"files": moment, "findings": None}))
        plain = TestClient(app).get("/data/changes", headers={"X-Nemesis-Project": str(DEFAULT_PROJECT_ID)})
    assert plain.status_code == 200 and event.data == plain.text
    assert json.loads(event.data) == {"files": "2026-12-11T19:04:30.950857Z", "findings": None}
    await stream.aclose()
