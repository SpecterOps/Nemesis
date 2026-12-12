"""Tests for the masterkey round cap and the out-of-process decryption pool."""

import asyncio
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import pytest
from impacket.dpapi import MasterKey as ImpacketMasterKey
from nemesis_dpapi import decryption_pool
from nemesis_dpapi.core import (
    MAX_BACKUP_KEY_BITS,
    MAX_MASTERKEY_ITERATIONS,
    MasterKey,
    MasterKeyFile,
    MasterKeyType,
    check_backup_key_size,
    decrypt_masterkey_bytes,
    masterkey_iteration_count,
)
from nemesis_dpapi.decryption_pool import MasterKeyDecryptionPool
from nemesis_dpapi.exceptions import MasterKeyDecryptionError, MasterKeyIterationCountError
from nemesis_dpapi.keys import MasterKeyEncryptionKey
from nemesis_dpapi.masterkey_decryptor import MasterKeyDecryptorService

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")

# masterkey_system.bin decrypts with the DPAPI_SYSTEM machine key (see test_core.py)
MACHINE_KEY = MasterKeyEncryptionKey.from_dpapi_system_cred(bytes.fromhex("dcfd03644f501805c189e15e9367b01415dea75a"))
USER_KEY = MasterKeyEncryptionKey.from_dpapi_system_cred(bytes.fromhex("4e25d96d26879ded571f5d48a6887455d28f66f5"))
WRONG_KEY = MasterKeyEncryptionKey.from_dpapi_system_cred(b"\x01" * 20)
SYSTEM_MASTERKEY_SHA1 = bytes.fromhex("b848ddc68f5250e5977bc52fd9671811ba3bc3b1")


@pytest.fixture
def system_masterkey(get_file_path) -> MasterKey:
    masterkey_file = MasterKeyFile.from_file(get_file_path("masterkey_system.bin"))
    return MasterKey(
        guid=masterkey_file.masterkey_guid,
        masterkey_type=MasterKeyType.SYSTEM,
        encrypted_key_usercred=masterkey_file.master_key,
    )


def with_iterations(masterkey: MasterKey, count: int) -> MasterKey:
    """Copy of the masterkey with its stored iteration count replaced."""
    data = bytearray(masterkey.encrypted_key_usercred)
    struct.pack_into("<I", data, 20, count)
    return masterkey.model_copy(update={"encrypted_key_usercred": bytes(data)})


@pytest.fixture
def pool():
    pool = MasterKeyDecryptionPool(max_workers=1, timeout=30)
    yield pool
    pool.shutdown()


def fail_if_called(*args, **kwargs):
    raise AssertionError("should not be called")


# --- round cap ---------------------------------------------------------------------------------------------------


def test_iteration_count_is_read_from_the_header(system_masterkey):
    assert masterkey_iteration_count(system_masterkey.encrypted_key_usercred) == 8000
    assert MAX_MASTERKEY_ITERATIONS >= 17400  # comfortably above every real Windows value


def test_huge_iteration_count_is_rejected_without_deriving(system_masterkey, monkeypatch):
    monkeypatch.setattr(ImpacketMasterKey, "deriveKey", fail_if_called)
    huge = with_iterations(system_masterkey, 2**31)

    start = time.perf_counter()
    with pytest.raises(MasterKeyIterationCountError):
        huge.decrypt(MACHINE_KEY)
    assert time.perf_counter() - start < 0.5


def test_iteration_count_error_is_a_decryption_error(system_masterkey):
    # Existing callers catch MasterKeyDecryptionError and skip the masterkey
    with pytest.raises(MasterKeyDecryptionError):
        with_iterations(system_masterkey, MAX_MASTERKEY_ITERATIONS + 1).decrypt(MACHINE_KEY)


def test_count_at_the_cap_is_allowed(system_masterkey):
    data = system_masterkey.encrypted_key_usercred
    assert decrypt_masterkey_bytes(data, MACHINE_KEY.key.value, max_iterations=8000)
    with pytest.raises(MasterKeyIterationCountError):
        decrypt_masterkey_bytes(data, MACHINE_KEY.key.value, max_iterations=7999)


def test_malformed_masterkey_raises_decryption_error(system_masterkey):
    data = bytearray(system_masterkey.encrypted_key_usercred)
    struct.pack_into("<I", data, 28, 0xDEADBEEF)  # unknown CryptAlgo -> KeyError inside impacket
    with pytest.raises(MasterKeyDecryptionError, match="Malformed"):
        decrypt_masterkey_bytes(bytes(data), MACHINE_KEY.key.value)
    with pytest.raises(MasterKeyDecryptionError, match="too short"):
        decrypt_masterkey_bytes(b"\x02\x00", MACHINE_KEY.key.value)


def test_backup_key_size_cap():
    check_backup_key_size({"rsapubkey": {"bitlen": 2048}})
    with pytest.raises(ValueError, match="exceeds"):
        check_backup_key_size({"rsapubkey": {"bitlen": MAX_BACKUP_KEY_BITS * 2}})


# --- pool: happy path ---------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pool_decrypts_with_the_right_key(pool, system_masterkey):
    result = await pool.decrypt(system_masterkey, [WRONG_KEY, USER_KEY, MACHINE_KEY])

    assert result is not None and result.is_decrypted
    assert result.guid == system_masterkey.guid
    assert result.plaintext_key_sha1 == SYSTEM_MASTERKEY_SHA1


@pytest.mark.asyncio
async def test_event_loop_keeps_running_during_decryption(pool, system_masterkey):
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    ticker_task = asyncio.create_task(ticker())
    try:
        # Three wrong keys at 8000 rounds each, plus worker start-up
        result = await pool.decrypt(system_masterkey, [WRONG_KEY, USER_KEY, MACHINE_KEY])
    finally:
        ticker_task.cancel()

    assert result is not None
    assert ticks >= 10


# --- pool: unhappy paths ------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pool_rejects_huge_iteration_count_without_a_worker(pool, system_masterkey, monkeypatch):
    monkeypatch.setattr(pool, "_get_executor", fail_if_called)

    start = time.perf_counter()
    assert await pool.decrypt(with_iterations(system_masterkey, 2**31), [MACHINE_KEY]) is None
    assert time.perf_counter() - start < 0.5


@pytest.mark.asyncio
async def test_failed_pairs_are_not_retried(pool, system_masterkey, monkeypatch):
    assert await pool.decrypt(system_masterkey, [WRONG_KEY, USER_KEY]) is None

    # Same pairs again: no worker is used
    monkeypatch.setattr(pool, "_get_executor", fail_if_called)
    assert await pool.decrypt(system_masterkey, [USER_KEY, WRONG_KEY]) is None
    monkeypatch.undo()

    # A new key for the same masterkey is still tried, and only that key is sent to the worker
    sent = []
    real = decryption_pool._decrypt_with_candidates

    def spy(encrypted, candidates, max_iterations):
        sent.append(candidates)
        return real(encrypted, candidates, max_iterations)

    pool._executor = ThreadPoolExecutor(max_workers=1)  # in-process so the spy is seen
    monkeypatch.setattr(decryption_pool, "_decrypt_with_candidates", spy)
    result = await pool.decrypt(system_masterkey, [WRONG_KEY, USER_KEY, MACHINE_KEY])
    pool._executor.shutdown()
    pool._executor = None

    assert result is not None and result.plaintext_key_sha1 == SYSTEM_MASTERKEY_SHA1
    assert sent == [[MACHINE_KEY.key.value]]


@pytest.mark.asyncio
async def test_timeout_kills_the_stuck_worker(system_masterkey):
    pool = MasterKeyDecryptionPool(max_workers=1, timeout=30, max_iterations=10**9)
    try:
        # Warm up so worker start-up does not count against the short timeout below
        assert await pool.decrypt(system_masterkey, [MACHINE_KEY]) is not None
        workers = list(pool._executor._processes.values())
        assert workers

        pool.timeout = 0.5
        slow = with_iterations(system_masterkey, 50_000_000)  # would take many minutes
        start = time.perf_counter()
        assert await pool.decrypt(slow, [MACHINE_KEY]) is None
        assert time.perf_counter() - start < 10
        assert all(not process.is_alive() for process in workers)

        # The timed-out pair is not retried, and the pool recovers for other work
        assert await pool.decrypt(slow, [MACHINE_KEY]) is None
        pool.timeout = 30
        assert await pool.decrypt(system_masterkey, [USER_KEY, MACHINE_KEY]) is not None
    finally:
        pool.shutdown()


@pytest.mark.asyncio
async def test_concurrent_attempts_are_limited_to_the_worker_count(system_masterkey, monkeypatch):
    pool = MasterKeyDecryptionPool(max_workers=2, timeout=30)
    lock = threading.Lock()
    running = 0
    peak = 0

    def slow_attempt(encrypted, candidates, max_iterations):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.05)
        with lock:
            running -= 1
        return None

    executor = ThreadPoolExecutor(max_workers=10)  # would allow 10 at once without the semaphore
    monkeypatch.setattr(pool, "_get_executor", lambda: executor)
    monkeypatch.setattr(decryption_pool, "_decrypt_with_candidates", slow_attempt)
    try:
        # Distinct masterkeys so the failed-pair cache does not short-circuit any of them
        masterkeys = [with_iterations(system_masterkey, 1000 + i) for i in range(8)]
        results = await asyncio.gather(*(pool.decrypt(mk, [MACHINE_KEY]) for mk in masterkeys))
    finally:
        executor.shutdown()

    assert results == [None] * 8
    assert peak == 2


# --- callers ------------------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_password_decryptor_skips_capped_masterkey_and_decrypts_the_rest(system_masterkey, monkeypatch):
    pool = MasterKeyDecryptionPool(max_workers=1, timeout=30)
    monkeypatch.setattr(decryption_pool, "_pool", pool)
    manager = MagicMock()
    huge = with_iterations(system_masterkey, 2**31)
    manager.get_masterkeys = AsyncMock(return_value=[huge, system_masterkey])
    manager.upsert_masterkey = AsyncMock()
    service = MasterKeyDecryptorService(manager)
    try:
        await service._decrypt_masterkeys_background([WRONG_KEY, MACHINE_KEY], object, PROJECT_A)
    finally:
        pool.shutdown()

    manager.upsert_masterkey.assert_awaited_once()
    upserted = manager.upsert_masterkey.await_args.args[0]
    assert upserted.guid == system_masterkey.guid
    assert upserted.plaintext_key_sha1 == SYSTEM_MASTERKEY_SHA1
