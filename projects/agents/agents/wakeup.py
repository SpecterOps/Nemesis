"""Waking this process's run-queue worker when a run is created here (plan §6.1, "Wake-ups").

The worker subscribes while it runs; `notify()` (called by runs.create_run once the row is committed) wakes every
subscriber. Pub/sub events and the worker's timer cover runs created elsewhere.
"""

from collections.abc import Callable

_listeners: set[Callable[[], None]] = set()


def subscribe(listener: Callable[[], None]) -> None:
    _listeners.add(listener)


def unsubscribe(listener: Callable[[], None]) -> None:
    _listeners.discard(listener)


def notify() -> None:
    for listener in list(_listeners):
        listener()
