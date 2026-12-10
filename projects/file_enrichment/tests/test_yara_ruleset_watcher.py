"""The YARA ruleset watcher: each worker reloads its rules when their version changes (file_enrichment.yara_ruleset_watcher).

The version comparison itself (reload on change, not when unchanged, a change mid-load, failures) is tested on the rule
manager in libs/file_enrichment_modules/tests/test_yara.py; these tests cover the loop around it."""

import asyncio
from types import SimpleNamespace

import pytest
from file_enrichment import yara_ruleset_watcher as watcher


class _FakeManager:
    """Answers reload_if_changed from a script: True/False, or an exception to raise."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = 0
        self.done = asyncio.Event()

    async def reload_if_changed(self) -> bool:
        self.calls += 1
        answer = self.answers.pop(0) if self.answers else False
        if not self.answers:
            self.done.set()
        if isinstance(answer, BaseException):
            raise answer
        return answer


@pytest.mark.asyncio
async def test_check_returns_whether_the_rules_were_reloaded():
    manager = _FakeManager([True, False])
    assert await watcher.check_yara_ruleset(manager) is True
    assert await watcher.check_yara_ruleset(manager) is False


@pytest.mark.asyncio
async def test_a_failed_check_is_logged_by_class_and_not_raised(monkeypatch):
    logged = []
    monkeypatch.setattr(watcher.logger, "warning", lambda message, **kw: logged.append((message, kw)))
    manager = _FakeManager([ConnectionError("password=hunter2 at db:5432")])

    assert await watcher.check_yara_ruleset(manager) is False
    ((message, kw),) = logged
    assert kw == {"error": "ConnectionError"}
    assert "hunter2" not in message


@pytest.mark.asyncio
async def test_the_watcher_keeps_checking_after_failures():
    manager = _FakeManager([False, RuntimeError("db down"), True, False])
    task = asyncio.create_task(watcher.watch_yara_ruleset(manager, 0.001))
    await asyncio.wait_for(manager.done.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert manager.calls == 4


@pytest.mark.asyncio
async def test_the_watcher_waits_an_interval_before_its_first_check():
    """The startup load already recorded the version: checking at once would only repeat that query."""
    manager = _FakeManager([False])
    task = asyncio.create_task(watcher.watch_yara_ruleset(manager, 60))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert manager.calls == 0


def test_rule_manager_is_found_on_the_yara_module():
    manager = _FakeManager([])
    assert watcher.yara_rule_manager({"yara": SimpleNamespace(rule_manager=manager)}) is manager


@pytest.mark.parametrize("modules", [{}, {"yara": SimpleNamespace()}, {"yara": SimpleNamespace(rule_manager=object())}])
def test_no_rule_manager_without_a_usable_yara_module(modules):
    assert watcher.yara_rule_manager(modules) is None
