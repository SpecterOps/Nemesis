"""Run CPU-bound masterkey decryption in killable worker processes.

Deriving a masterkey encryption key takes thousands of pure-Python HMAC rounds, and the round count comes from
the uploaded masterkey file. The background decryption tasks run on the service's main event loop, so the work
is sent to a small spawn-based process pool instead:

- masterkeys whose iteration count exceeds the cap are refused before any work is queued,
- a semaphore limits concurrent attempts to the number of workers (so the timeout measures run time, not queueing),
- an attempt that runs past the timeout gets the pool's processes killed; the pool is recreated on next use,
- (masterkey, key) pairs that already failed are not tried again in this process.
"""

import asyncio
import hashlib
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool

from common.logger import get_logger
from common.settings import cached_settings

from nemesis_dpapi.settings import DpapiSettings

from .core import (
    MAX_MASTERKEY_ITERATIONS,
    MasterKey,
    PlaintextSource,
    check_masterkey_iteration_count,
    decrypt_masterkey_bytes,
)
from .exceptions import MasterKeyDecryptionError, MasterKeyIterationCountError
from .keys import MasterKeyEncryptionKey

logger = get_logger(__name__)

_settings = cached_settings(DpapiSettings)
DEFAULT_WORKERS = _settings.dpapi_decrypt_workers
DEFAULT_TIMEOUT_SECONDS = _settings.dpapi_decrypt_timeout_seconds
MAX_FAILED_PAIRS = 100_000


def _decrypt_with_candidates(
    encrypted_key_usercred: bytes, candidate_keys: list[bytes], max_iterations: int
) -> tuple[int, bytes] | None:
    """Worker-process entry point: return (index of the key that worked, plaintext masterkey), or None."""
    for index, key in enumerate(candidate_keys):
        try:
            return index, decrypt_masterkey_bytes(encrypted_key_usercred, key, max_iterations)
        except MasterKeyIterationCountError:
            raise
        except MasterKeyDecryptionError:
            continue
    return None


class MasterKeyDecryptionPool:
    """Decrypts masterkeys in worker processes with a cap on rounds, a timeout and a concurrency limit."""

    def __init__(
        self,
        max_workers: int = DEFAULT_WORKERS,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_iterations: int = MAX_MASTERKEY_ITERATIONS,
    ) -> None:
        self.max_workers = max(1, max_workers)
        self.timeout = timeout
        self.max_iterations = max_iterations
        self._executor: ProcessPoolExecutor | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._semaphore_loop: asyncio.AbstractEventLoop | None = None
        self._failed_pairs: set[tuple[bytes, bytes]] = set()

    def _get_executor(self) -> ProcessPoolExecutor:
        if self._executor is None:
            # spawn, not fork: the service is multi-threaded
            self._executor = ProcessPoolExecutor(
                max_workers=self.max_workers, mp_context=multiprocessing.get_context("spawn")
            )
        return self._executor

    def _get_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._semaphore is None or self._semaphore_loop is not loop:
            self._semaphore = asyncio.Semaphore(self.max_workers)
            self._semaphore_loop = loop
        return self._semaphore

    def _kill_executor(self, executor: ProcessPoolExecutor | None = None) -> None:
        """Kill the pool's worker processes; the next attempt starts a fresh pool.

        With an executor given, only act if it is still the current one (another attempt may already
        have replaced it).
        """
        if executor is not None and executor is not self._executor:
            return
        executor, self._executor = self._executor, None
        if executor is None:
            return
        processes = list((getattr(executor, "_processes", None) or {}).values())
        for process in processes:
            try:
                process.kill()
            except (OSError, ValueError):  # already exited or closed
                pass
        executor.shutdown(wait=False, cancel_futures=True)
        for process in processes:
            process.join(timeout=5)

    def shutdown(self) -> None:
        """Stop the worker processes (killing any running attempt)."""
        self._kill_executor()

    def _remember_failed(self, pairs: list[tuple[bytes, bytes]]) -> None:
        if len(self._failed_pairs) + len(pairs) > MAX_FAILED_PAIRS:
            self._failed_pairs.clear()
        self._failed_pairs.update(pairs)

    async def decrypt(
        self,
        masterkey: MasterKey,
        keys: list[MasterKeyEncryptionKey],
        source: PlaintextSource = PlaintextSource.CREDENTIAL,
    ) -> MasterKey | None:
        """Try each key against the masterkey in a worker process.

        A key only "works" if the MASTERKEY structure's HMAC checks out, so the returned masterkey is verified,
        with ``source`` (CREDENTIAL or DPAPI_SYSTEM) as its plaintext source.

        Returns the decrypted masterkey, or None if no key worked, the masterkey was refused (too many
        iteration rounds), the attempt timed out or the worker died. Never raises for bad masterkeys.
        """
        encrypted = masterkey.encrypted_key_usercred
        if not encrypted or not keys:
            return None

        try:
            check_masterkey_iteration_count(encrypted, self.max_iterations)
        except MasterKeyIterationCountError as e:
            logger.warning(f"Skipping masterkey {masterkey.guid}: {type(e).__name__}")
            return None
        except MasterKeyDecryptionError as e:
            logger.debug(f"Skipping masterkey {masterkey.guid}: {type(e).__name__}")
            return None

        masterkey_id = hashlib.sha256(encrypted).digest()
        candidates = [k.key.value for k in keys if (masterkey_id, k.key.value) not in self._failed_pairs]
        candidates = list(dict.fromkeys(candidates))
        if not candidates:
            return None
        pairs = [(masterkey_id, key) for key in candidates]

        async with self._get_semaphore():
            loop = asyncio.get_running_loop()
            executor = self._get_executor()
            try:
                future = loop.run_in_executor(
                    executor, _decrypt_with_candidates, encrypted, candidates, self.max_iterations
                )
                result = await asyncio.wait_for(future, self.timeout)
            except TimeoutError:
                logger.warning(
                    f"Decryption of masterkey {masterkey.guid} exceeded {self.timeout}s; killing worker processes"
                )
                self._kill_executor(executor)
                self._remember_failed(pairs)
                return None
            except BrokenProcessPool:
                # A worker died, or the pool was killed because of another attempt's timeout
                logger.warning(f"Decryption worker pool broke while decrypting masterkey {masterkey.guid}")
                self._kill_executor(executor)
                return None
            except MasterKeyDecryptionError as e:
                logger.warning(f"Skipping masterkey {masterkey.guid}: {type(e).__name__}")
                self._remember_failed(pairs)
                return None

        if result is None:
            self._remember_failed(pairs)
            return None

        index, plaintext = result
        self._remember_failed(pairs[:index])
        return masterkey.with_plaintext_key(plaintext, source=source)


_pool: MasterKeyDecryptionPool | None = None


def get_decryption_pool() -> MasterKeyDecryptionPool:
    """Return the process-wide masterkey decryption pool."""
    global _pool
    if _pool is None:
        _pool = MasterKeyDecryptionPool()
    return _pool


def shutdown_decryption_pool() -> None:
    """Stop the process-wide pool's workers, if any were started."""
    if _pool is not None:
        _pool.shutdown()
