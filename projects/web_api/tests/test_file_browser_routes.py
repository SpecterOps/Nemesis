"""Tests for the file browser queries (web_api.file_browser_routes) with a fake database."""

import uuid
from unittest.mock import patch

import psycopg
from auth_helpers import make_principal
from common.auth.scoped import ScopedPool
from fake_db import FakePool
from web_api import file_browser_routes as fb

P1 = uuid.UUID("00000000-0000-0000-0000-0000000000a1")
P2 = uuid.UUID("00000000-0000-0000-0000-0000000000a2")


def test_list_sources_groups_status_counts():
    rows = [
        (P1, "p1", "A", "collected", 3),
        (P1, "p1", "A", "not_exists", 2),
        (P2, "p2", "A", "needs_to_be_collected", 1),
    ]
    pool = FakePool([rows])
    assert fb.list_sources(pool) == [
        {
            "project_id": P1,
            "project_name": "p1",
            "source": "A",
            "total_files": 5,
            "status_counts": {"collected": 3, "not_exists": 2},
        },
        # the same source in another project is a separate entry
        {
            "project_id": P2,
            "project_name": "p2",
            "source": "A",
            "total_files": 1,
            "status_counts": {"needs_to_be_collected": 1},
        },
    ]
    assert "JOIN projects p ON p.id = fl.project_id" in pool.executed[0][0]


def test_list_sources_empty():
    assert fb.list_sources(FakePool([[]])) == []


def test_list_children_root_first_page():
    oid = uuid.uuid4()
    pool = FakePool(
        [
            [("Users",), ("data",), ("data",), ("Users",)],  # folder walk (children may repeat)
            [(2,)],  # file count
            [("/top.txt", oid, "collected"), ("other", None, "not_exists")],
            [],  # none of the files is a container with members
        ]
    )
    result = fb.list_children(pool, P1, "S", "", limit=10)
    assert [f["name"] for f in result["folders"]] == ["data", "Users"]  # deduped, case-insensitive order
    assert result["folders"][0]["path"] == "data"
    assert result["files"] == [
        {"name": "top.txt", "path": "/top.txt", "object_id": str(oid), "status": "collected"},
        {"name": "other", "path": "other", "object_id": None, "status": "not_exists"},
    ]
    assert result["total_files"] == 2
    assert result["next_cursor"] is None
    assert result["folders_truncated"] is False
    walk_sql, walk_params = pool.executed[0]
    assert "WITH RECURSIVE" in walk_sql
    assert walk_params["prefix"] == ""


def test_list_children_subfolder_paths_and_paging():
    rows = [(f"/a/b/f{i}", None, "collected") for i in range(3)]
    pool = FakePool([[("c",)], [(10,)], rows, []])
    result = fb.list_children(pool, P1, "S", "/a/b/", limit=2)
    assert result["path"] == "a/b"
    assert result["folders"] == [{"name": "c", "path": "a/b/c"}]
    assert len(result["files"]) == 2
    assert result["next_cursor"] == "/a/b/f1"
    walk_params = pool.executed[0][1]
    assert walk_params["lower"] == "a/b/" and walk_params["upper"] == "a/b0"
    assert walk_params["offset"] == len("a/b") + 2
    file_sql, file_params = pool.executed[2]
    assert file_params["folder"] == "a/b"
    assert file_params["project_id"] == P1 and "project_id = %(project_id)s" in file_sql
    assert walk_params["project_id"] == P1 and pool.executed[0][0].count("project_id = %(project_id)s") == 3
    assert file_params["limit"] == 3  # one extra row to detect another page


def test_list_children_with_cursor_skips_folders():
    pool = FakePool([[(5,)], [("/a/z", None, "collected")], []])
    result = fb.list_children(pool, "P", "S", "a", cursor="/a/y", limit=2)
    assert result["folders"] == []
    assert result["next_cursor"] is None
    sql, params = pool.executed[1]
    assert "path > %(cursor)s" in sql
    assert params["cursor"] == "/a/y"


def test_list_children_search_filters_and_escapes():
    pool = FakePool([[("abc",), ("xyz",)], [(0,)], []])
    result = fb.list_children(pool, "P", "S", "", search="  b_% ")
    # folder names are filtered in Python, case-insensitively, on the raw term
    assert result["folders"] == []
    pool = FakePool([[("ABC",), ("xyz",)], [(0,)], []])
    result = fb.list_children(pool, "P", "S", "", search="b")
    assert [f["name"] for f in result["folders"]] == ["ABC"]
    count_sql, _params = pool.executed[1]
    assert "ILIKE %(pattern)s" in count_sql
    pool = FakePool([[], [(0,)], []])
    fb.list_children(pool, "P", "S", "", search="50%_off\\")
    assert pool.executed[1][1]["pattern"] == "%50\\%\\_off\\\\%"


def test_list_children_limit_is_clamped():
    pool = FakePool([[], [(0,)], []])
    fb.list_children(pool, "P", "S", "", limit=100000)
    assert pool.executed[2][1]["limit"] == fb.MAX_PAGE_SIZE + 1
    pool = FakePool([[], [(0,)], []])
    fb.list_children(pool, "P", "S", "", limit=0)
    assert pool.executed[2][1]["limit"] == 2


def test_list_children_reports_truncated_folders():
    names = [(f"d{i}",) for i in range(5)]
    pool = FakePool([names, [(0,)], []])
    with patch.object(fb, "MAX_FOLDERS", 3):
        result = fb.list_children(pool, "P", "S", "")
    assert result["folders_truncated"] is True
    assert len(result["folders"]) == 3


def test_list_children_container_without_stored_file_is_a_container_folder():
    # An uploaded container is not stored: its '<name>!' folder is listed as the container
    pool = FakePool(
        [
            [("collect.zip!",), ("real!",), ("Users",)],  # folder walk
            [("C:/collect.zip",)],  # container_processing: only collect.zip is a container ('real!' is a folder)
            [],  # no listed file C:/collect.zip
            [(0,)],
            [],
        ]
    )
    result = fb.list_children(pool, P1, "S", "C:")
    assert result["folders"] == [
        {"name": "collect.zip!", "path": "C:/collect.zip!", "container": True},
        {"name": "real!", "path": "C:/real!"},
        {"name": "Users", "path": "C:/Users"},
    ]
    assert result["containers"] == []
    # container_path is matched as stored, with or without the leading slash
    assert sorted(pool.executed[1][1][2]) == ["/C:/collect.zip", "/C:/real", "C:/collect.zip", "C:/real"]


def test_list_children_stored_container_is_its_file_row():
    oid = uuid.uuid4()
    pool = FakePool(
        [
            [("collect.zip!",)],
            [("C:/collect.zip",)],
            [("C:/collect.zip", oid, "collected")],  # the archive is a listed file of this folder
            [(2,)],
            [("/C:/collect.zip", oid, "collected"), ("/C:/notes.txt", None, "collected")],
            [("C:/collect.zip",)],  # it has listed members
        ]
    )
    result = fb.list_children(pool, P1, "S", "C:")
    assert result["folders"] == []  # no separate 'collect.zip!' sibling
    assert result["files"][0]["contents_path"] == "C:/collect.zip!"
    assert "contents_path" not in result["files"][1]
    contents_sql, contents_params = pool.executed[5]
    assert "container_processing" in contents_sql and "file_listings" in contents_sql
    assert contents_params["paths"] == ["C:/collect.zip", "C:/notes.txt", "/C:/collect.zip", "/C:/notes.txt"]


def test_list_children_inside_nested_containers_names_them():
    oid = uuid.uuid4()
    pool = FakePool(
        [
            [],  # no sub-folders
            [(1,)],
            [("/C:/outer.zip!/inner.7z!/a/f.txt", None, "collected")],
            [],  # f.txt is no container
            [("C:/outer.zip",), ("C:/outer.zip!/inner.7z",)],  # both segments are containers
            [("C:/outer.zip!/inner.7z", oid, "collected")],  # inner.7z was stored (extracted from the viewer)
            [],  # outer.zip was uploaded, not stored
        ]
    )
    result = fb.list_children(pool, P1, "S", "C:/outer.zip!/inner.7z!/a")
    assert result["containers"] == [
        {"path": "C:/outer.zip!", "name": "outer.zip", "object_id": None},
        {"path": "C:/outer.zip!/inner.7z!", "name": "inner.7z", "object_id": str(oid)},
    ]
    assert sorted(pool.executed[4][1][2]) == [
        "/C:/outer.zip", "/C:/outer.zip!/inner.7z", "C:/outer.zip", "C:/outer.zip!/inner.7z",
    ]  # fmt: skip


def test_list_children_bang_folder_without_import_is_a_plain_folder():
    # A member path can't make a container: 'evil!' has no container_processing row
    pool = FakePool([[], [(0,)], [], []])
    result = fb.list_children(pool, P1, "S", "C:/evil!/x")
    assert result["containers"] == []


def test_list_collection_paths_with_linkings():
    oid = uuid.uuid4()
    pool = FakePool(
        [
            [(3,)],
            [("/x/need1",), ("/x/need2",)],
            [("/x/need1", "/x/req.dll", "dll", oid), ("/x/need1", "/x/other.exe", "exe", None)],
        ]
    )
    result = fb.list_collection_paths(pool, "P", "S", offset=0, limit=2)
    assert result["total"] == 3
    assert result["paths"] == [
        {
            "path": "/x/need1",
            "linkings": [
                {"requiredBy": "/x/req.dll", "requiredByObjectId": str(oid), "reason": "dll"},
                {"requiredBy": "/x/other.exe", "requiredByObjectId": None, "reason": "exe"},
            ],
        },
        {"path": "/x/need2", "linkings": []},
    ]
    _link_sql, link_params = pool.executed[2]
    assert link_params == ["P", "S", ["/x/need1", "/x/need2"]]


def test_list_collection_paths_empty_page_skips_linkings_query():
    pool = FakePool([[(0,)], []])
    result = fb.list_collection_paths(pool, "P", "S", offset=-5, search="abc")
    assert result["paths"] == [] and result["total"] == 0 and result["offset"] == 0
    assert len(pool.executed) == 2
    assert pool.executed[0][1]["pattern"] == "%abc%"


# ---------------------------------------------------------------- endpoints


def test_children_endpoint(client):
    payload = {"folders": [], "files": [], "total_files": 0, "next_cursor": None}
    with (
        patch("web_api.main.user_db"),
        patch("web_api.file_browser_routes.list_children", return_value=payload) as mock_list,
    ):
        response = client.get(
            "/file-browser/children", params={"project_id": str(P1), "source": "S", "path": "a/b", "limit": 50}
        )
    assert response.status_code == 200
    assert response.json() == payload
    args = mock_list.call_args.args
    assert args[1:] == (P1, "S", "a/b", None, 50, None)


def test_children_endpoint_validation(client):
    assert client.get("/file-browser/children").status_code == 422  # project and source required
    assert client.get("/file-browser/children", params={"source": "S"}).status_code == 422
    assert client.get("/file-browser/collection", params={"source": "S"}).status_code == 422
    params = {"project_id": str(P1), "source": "S", "limit": 5000}
    assert client.get("/file-browser/children", params={**params, "project_id": "P", "limit": 5}).status_code == 422
    assert client.get("/file-browser/children", params=params).status_code == 422


def test_collection_endpoint_error(client):
    with (
        patch("web_api.main.user_db"),
        patch("web_api.file_browser_routes.list_collection_paths", side_effect=RuntimeError("boom")),
    ):
        response = client.get("/file-browser/collection", params={"project_id": str(P1), "source": "S"})
    assert response.status_code == 500


def test_sources_endpoint(client):
    with patch("web_api.main.user_db"), patch("web_api.file_browser_routes.list_sources", return_value=[]):
        response = client.get("/file-browser/sources")
    assert response.status_code == 200
    assert response.json() == []


# ---------------------------------------------------------------- statement timeout

READ_LIMITED = {"read_only": True, "statement_timeout_ms": fb.STATEMENT_TIMEOUT_MS}


def test_every_query_is_read_only_with_a_statement_timeout():
    assert fb.STATEMENT_TIMEOUT_MS == 30_000
    pool = FakePool([[]])
    fb.list_sources(pool)
    pool_children = FakePool([[], [(0,)], [], []])
    fb.list_children(pool_children, P1, "S", "")
    pool_collection = FakePool([[(0,)], []])
    fb.list_collection_paths(pool_collection, P1, "S")
    for used in (pool, pool_children, pool_collection):
        assert used.connection_options == [READ_LIMITED]


def test_the_timeout_reaches_postgres_through_the_scoped_pool():
    """ScopedPool names it with the caller, transaction-local, as the first statement of the transaction."""
    pool = FakePool([[()], []])
    fb.list_sources(ScopedPool(pool, make_principal()))
    set_caller_sql, set_caller_params = pool.executed[0]
    assert "set_config('transaction_read_only', 'on', true)" in set_caller_sql
    assert "set_config('statement_timeout', %s, true)" in set_caller_sql
    assert set_caller_params[-1] == "30000"


def _cancelled():
    return psycopg.errors.QueryCanceled("canceling statement due to statement timeout")


def test_a_cancelled_query_is_a_504_on_every_endpoint(client):
    calls = [
        ("list_sources", "/file-browser/sources", {}),
        ("list_children", "/file-browser/children", {"project_id": str(P1), "source": "S"}),
        ("list_collection_paths", "/file-browser/collection", {"project_id": str(P1), "source": "S"}),
    ]
    for function, url, params in calls:
        with patch("web_api.main.user_db"), patch(f"web_api.file_browser_routes.{function}", side_effect=_cancelled()):
            response = client.get(url, params=params)
        assert response.status_code == 504, url
        assert response.json() == {
            "detail": fb.TIMEOUT_DETAIL,
            "details": "canceling statement due to statement timeout",
        }
