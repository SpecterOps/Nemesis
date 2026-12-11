"""When the open change streams (GET /data/changes/stream) look again: at a wake-up from the database
(common/change_signal.py), and on a timer in case one was missed.

One hub per worker process: its own listening connection, started with the first stream, wakes that worker's streams.
A wake-up says nothing about what was written. Each stream answers it by asking, as its caller, for the caller's own
markers (web_api.data.routes), so who is told what is decided by the same row-level security as every other read.
"""

import asyncio

from common.change_signal import Listening, listen_for_changes
from common.db import get_postgres_connection_str

# A stream looks on its own this often while wake-ups arrive (one lost on a dropped connection is then caught), and
# this often while they don't (the listening connection is down, or a pooling proxy swallows them)
CHECK_SECONDS = 15.0
CHECK_SECONDS_UNHEARD = 3.0
# A stream looks at most this often, however fast the wake-ups come (an upload writes many files a second)
MIN_SECONDS_BETWEEN_LOOKS = 1.0


class ChangeHub:
    def __init__(self) -> None:
        self._signal = asyncio.Event()
        self._listener: asyncio.Task[None] | None = None
        self.listening = Listening()

    def start(self) -> None:
        """Listen for wake-ups from now on (once per process; from the event loop)."""
        if self._listener is None or self._listener.done():
            self._listener = asyncio.create_task(
                listen_for_changes(get_postgres_connection_str, self.wake, self.listening)
            )

    async def stop(self) -> None:
        listener, self._listener = self._listener, None
        if listener is not None:
            listener.cancel()
            await asyncio.gather(listener, return_exceptions=True)

    @property
    def signal(self) -> asyncio.Event:
        """Set at the next wake-up. Take it before looking, wait on it afterwards: a wake-up that comes while looking
        is then not missed."""
        return self._signal

    def wake(self) -> None:
        signal, self._signal = self._signal, asyncio.Event()
        signal.set()

    async def wait(self, signal: asyncio.Event) -> None:
        """Until SIGNAL's wake-up, or the next look on the timer."""
        try:
            await asyncio.wait_for(signal.wait(), CHECK_SECONDS if self.listening.hears else CHECK_SECONDS_UNHEARD)
        except TimeoutError:
            pass


change_hub = ChangeHub()
