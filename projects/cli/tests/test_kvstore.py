import sqlite3
import subprocess
import sys
import textwrap

import pytest
from nemesis_cli.kvstore import KVStore, StoreLockedError, _prefix_upper_bound


@pytest.fixture
def store(tmp_path):
    with KVStore(tmp_path / "state.sqlite") as db:
        yield db


def test_get_missing_key_returns_none(store):
    assert store.get("missing") is None


def test_put_text_and_bytes_read_back_as_bytes(store):
    store.put("text", "héllo")
    store.put("raw", b"\x00\xff")
    assert store.get("text") == "héllo".encode()
    assert store.get("raw") == b"\x00\xff"


def test_put_overwrites(store):
    store.put("key", "one")
    store.put("key", "two")
    assert store.get("key") == b"two"


def test_delete_and_delete_missing(store):
    store.put("key", "value")
    store.delete("key")
    store.delete("never-existed")
    assert store.get("key") is None


def test_write_batch_applies_puts_and_deletes(store):
    store.put("old", "x")
    store.write_batch({"a": "1", "b": b"2"}, ["old"])
    assert store.items() == [("a", b"1"), ("b", b"2")]


def test_write_batch_is_atomic_when_a_value_cannot_be_encoded(store):
    store.put("kept", "original")
    with pytest.raises(TypeError):
        store.write_batch({"kept": "changed", "new": "value", "bad": object()}, ["kept"])  # type: ignore[dict-item]
    assert store.get("kept") == b"original"
    assert store.get("new") is None


def test_items_filters_by_prefix_literally(store):
    # % and _ are LIKE wildcards; the prefix match must not treat them specially.
    store.write_batch({"p:1": "a", "p:2": "b", "q:1": "c", "p%x": "d", "p_x": "e"})
    assert store.items("p:") == [("p:1", b"a"), ("p:2", b"b")]
    assert store.items("p%") == [("p%x", b"d")]
    assert store.items("nothing") == []


def test_data_persists_across_reopen(tmp_path):
    path = tmp_path / "state.sqlite"
    with KVStore(path) as db:
        db.put("key", "value")
    with KVStore(path) as db:
        assert db.get("key") == b"value"


def test_new_file_is_private(tmp_path):
    path = tmp_path / "state.sqlite"
    KVStore(path).close()
    assert (path.stat().st_mode & 0o777) == 0o600


def test_use_after_close_raises(tmp_path):
    db = KVStore(tmp_path / "state.sqlite")
    db.close()
    with pytest.raises(sqlite3.ProgrammingError):
        db.get("key")


def test_second_process_cannot_open_a_store_in_use(tmp_path):
    path = tmp_path / "state.sqlite"
    with KVStore(path) as db:
        db.put("key", "value")
        script = textwrap.dedent(
            f"""
            from nemesis_cli.kvstore import KVStore, StoreLockedError
            try:
                KVStore({str(path)!r})
            except StoreLockedError:
                raise SystemExit(3)
            """
        )
        result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
        assert result.returncode == 3, result.stderr
    # Once closed, another opener succeeds.
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr


def test_open_raises_store_locked_error_in_process(tmp_path):
    path = tmp_path / "state.sqlite"
    with KVStore(path):
        with pytest.raises(StoreLockedError, match="in use"):
            KVStore(path)


def test_path_that_is_a_directory_fails(tmp_path):
    with pytest.raises(OSError):
        KVStore(tmp_path)


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [
        ("", None),
        ("p:", "p;"),
        ("a\U0010ffff", "b"),
        ("\U0010ffff", None),
        ("a\ud7ff", "a\ue000"),
    ],
)
def test_prefix_upper_bound(prefix, expected):
    assert _prefix_upper_bound(prefix) == expected


def test_items_matches_keys_near_the_range_bounds(store):
    keys = ["p", "p:", "p:\U0010ffff", "p:\U0010ffffz", "p;", "p:\x00", "o\U0010ffff", "\U0010ffff", "\U0010ffffa"]
    store.write_batch(dict.fromkeys(keys, "v"))
    for prefix in ["", "p", "p:", "\U0010ffff", "p:\U0010ffff"]:
        assert [key for key, _ in store.items(prefix)] == sorted(k for k in keys if k.startswith(prefix)), prefix


def test_items_uses_the_primary_key_index(store):
    plan = store._conn.execute(
        "EXPLAIN QUERY PLAN SELECT key, value FROM kv WHERE key >= ? AND key < ? ORDER BY key", ("p:", "p;")
    ).fetchall()
    assert any("SEARCH" in row[-1] for row in plan), plan


def test_closed_store_leaves_no_journal_files(tmp_path):
    path = tmp_path / "state.sqlite"
    with KVStore(path) as db:
        db.put("key", "value")
    assert [p.name for p in tmp_path.iterdir()] == ["state.sqlite"]
