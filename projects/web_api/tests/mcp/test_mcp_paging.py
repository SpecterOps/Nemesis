"""mcp/db.py paging helpers: row caps, keyset pagination and cursors, counts and group_by (no real database)."""

import base64
import json
from datetime import UTC, datetime
from uuid import UUID

import pytest
from fake_db import FakeCursor
from mcp.server.mcpserver.exceptions import ToolError
from web_api.mcp import db
from web_api.mcp.db import Order, SortKey, clamp_limit, count_rows, fetch_page, group_counts
from web_api.mcp.filters import Where

ORDER = Order(
    {
        "timestamp": SortKey("fe.timestamp", "timestamp"),
        "size": SortKey("fe.size", "int"),
        "name": SortKey("fe.file_name", "text"),
    },
    default="timestamp",
    tiebreak=SortKey("fe.object_id", "uuid"),
)
SCOPE = {"tool": "search_files", "project_id": "alpha"}
U1, U2, U3 = (UUID(f"00000000-0000-0000-0000-00000000000{i}") for i in (1, 2, 3))
T1 = datetime(2026, 1, 1, tzinfo=UTC)
T2 = datetime(2026, 1, 2, tzinfo=UTC)
SELECT = "SELECT fe.object_id, fe.path FROM files_enriched fe JOIN x ON x.id = fe.id"


def keyset(sort=None, descending=True, cursor=None, scope=SCOPE):
    """A keyset for SORT in the direction DESCENDING says (spelled as a caller would: '-' for descending)."""
    return ORDER.keyset(f"-{sort}" if sort and descending else sort, descending, cursor, scope=scope)


def run(rows, ks, limit=2, where=None):
    cur = FakeCursor([rows])
    page = fetch_page(cur, SELECT, where or Where(), ks, limit)
    return page, cur.executed


# --- limits -----------------------------------------------------------------------------------------------------


def test_limit_defaults_and_accepts_the_range():
    assert clamp_limit(None) == 25
    assert clamp_limit(1) == 1 and clamp_limit(200) == 200
    assert clamp_limit(None, default=100, maximum=1000) == 100
    assert clamp_limit(1000, maximum=1000) == 1000


@pytest.mark.parametrize("bad", [0, -1, 201, True, "5", 2.5])
def test_limit_outside_the_range_is_an_error_not_a_silent_change(bad):
    with pytest.raises(ToolError, match="from 1 to 200"):
        clamp_limit(bad)


# --- keyset -----------------------------------------------------------------------------------------------------


def test_the_first_page_has_no_cursor_condition_and_orders_by_sort_then_tiebreak():
    page, executed = run([(U1, "/a", T2, U1), (U2, "/b", T1, U2)], keyset())
    sql, params = executed[0]
    assert sql == (
        "SELECT fe.object_id, fe.path, fe.timestamp, fe.object_id FROM files_enriched fe JOIN x ON x.id = fe.id "
        "WHERE TRUE ORDER BY fe.timestamp DESC, fe.object_id DESC LIMIT %(page_limit)s"
    )
    assert params == {"page_limit": 3}
    assert page.rows == [(U1, "/a"), (U2, "/b")]
    assert not page.has_more and page.next_cursor is None


def test_ascending_order_and_other_sorts():
    ks = keyset("size", descending=False)
    assert ks.order_by == "fe.size ASC, fe.object_id ASC"
    assert ks.select_columns == "fe.size, fe.object_id"


def test_one_extra_row_means_more_and_is_not_returned():
    page, _ = run([(U1, "a", T2, U1), (U2, "b", T1, U2), (U3, "c", T1, U3)], keyset())
    assert len(page.rows) == 2 and page.has_more
    assert page.next_cursor is not None
    assert page.cursor_after(1) != page.next_cursor
    assert page.cursor_after(0) is None and page.cursor_after(3) is None


def test_the_cursor_continues_strictly_after_the_last_row_descending():
    first, _ = run([(U1, "a", T2, U1), (U2, "b", T1, U2), (U3, "c", T1, U3)], keyset())
    where = Where().add("fe.project_id = {}", "alpha")
    _, executed = run([], keyset(cursor=first.next_cursor), where=where)
    sql, params = executed[0]
    assert "WHERE (fe.project_id = %(p0)s) AND ((fe.timestamp, fe.object_id) < (%(p1)s, %(p2)s))" in sql
    assert params["p0"] == "alpha"
    assert params["p1"] == T1 and params["p2"] == U2


def test_a_bounded_sort_also_bounds_the_sort_column_alone_after_a_cursor():
    """For an order whose tiebreak spans two tables: `col <= v` is an index condition where the row comparison is not."""
    for descending, op in ((True, "<="), (False, ">=")):
        order = Order(
            {"timestamp": SortKey("fe.timestamp", "timestamp")},
            "timestamp",
            SortKey("(pc.object_id::text || ':' || lpad(pc.chunk_number::text, 10, '0'))", "text"),
            bound_sort=True,
        )
        first = order.keyset(None, descending, None, scope=SCOPE)
        page, _ = run([(U1, "/a", T2, "x:1"), (U2, "/b", T1, "x:2")], first, limit=1)
        _, executed = run([], order.keyset(None, descending, page.next_cursor, scope=SCOPE))
        sql, params = executed[0]
        assert f"(fe.timestamp {op} %(p0)s)" in sql
        assert "(fe.timestamp, (pc.object_id::text" in sql and params["p0"] == T2 and params["p1"] == T2
        assert params["p2"] == "x:1"


def test_an_order_without_the_bound_adds_only_the_row_comparison():
    _, executed = run([], keyset(cursor=run([(U1, "a", T2, U1), (U2, "b", T1, U2)], keyset(), limit=1)[0].next_cursor))
    assert "fe.timestamp <=" not in executed[0][0] and "fe.timestamp >=" not in executed[0][0]


def test_the_cursor_continues_strictly_after_the_last_row_ascending():
    ks = keyset("size", descending=False)
    page, _ = run([(U1, "a", 5, U1), (U2, "b", 9, U2), (U3, "c", 9, U3)], ks)
    follow = keyset("size", descending=False, cursor=page.next_cursor)
    _, executed = run([], follow)
    assert "((fe.size, fe.object_id) > (%(p0)s, %(p1)s))" in executed[0][0]
    assert executed[0][1]["p0"] == 9 and executed[0][1]["p1"] == U2


def test_text_sorts_round_trip():
    ks = keyset("name")
    page, _ = run([(U1, "a", "readme.txt", U1), (U2, "b", "a", U2), (U3, "c", "a", U3)], ks)
    _, executed = run([], keyset("name", cursor=page.next_cursor))
    assert executed[0][1]["p0"] == "a"


ORDER_SIZE = Order({"size": SortKey("fe.size", "int")}, "size", SortKey("fe.object_id", "uuid"))


def test_paging_by_cursor_returns_each_row_exactly_once_even_with_ties():
    # (size, object_id), many ties on size, in descending order as the database would return them
    table = sorted(((i // 3, UUID(int=i)) for i in range(1, 11)), reverse=True)
    seen, cursor = [], None
    for _ in range(10):
        ks = ORDER_SIZE.keyset("-size", True, cursor, scope=SCOPE)
        where = ks.apply(Where())
        after = tuple(where.params.values())  # (size, object_id) of the cursor, if any
        rows = [r for r in table if not after or r < after]  # the 'database': strictly after, in order
        cur = FakeCursor([[(r[1], "p", r[0], r[1]) for r in rows[:4]]])  # limit 3 + 1
        page = fetch_page(cur, SELECT, Where(), ks, 3)
        seen += [r[0] for r in page.rows]
        cursor = page.next_cursor
        if not cursor:
            break
    assert seen == [r[1] for r in table]


def test_an_unknown_sort_is_an_error_listing_the_valid_ones():
    with pytest.raises(ToolError, match=r"Unknown sort.*name, size, timestamp"):
        keyset("password; DROP TABLE x")


def test_the_default_sort_is_used_when_none_is_given():
    assert keyset(None).sort.column == "fe.timestamp"


def test_select_must_have_the_expected_shape():
    with pytest.raises(ValueError, match="select must be"):
        fetch_page(FakeCursor([[]]), "DELETE FROM x", Where(), keyset(), 2)


def test_a_null_sort_value_is_a_programming_error_not_a_bad_cursor():
    page, _ = run([(U1, "a", None, U1), (U2, "b", None, U2), (U3, "c", None, U3)], keyset())
    with pytest.raises(ValueError, match="NULL"):
        _ = page.next_cursor


# --- cursors: validation on the way back in -----------------------------------------------------------------------


def good_cursor(sort="timestamp", scope=SCOPE):
    ks = keyset(sort, scope=scope)
    value = {"timestamp": T1, "size": 5, "name": "a"}[sort]
    return ks.cursor_for(value, U2)


def raw_cursor(payload):
    return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")


def accepts(cursor, sort="timestamp", scope=SCOPE):
    keyset(sort, cursor=cursor, scope=scope).apply(Where())


def test_a_cursor_is_opaque_urlsafe_text():
    cursor = good_cursor()
    assert cursor.isascii() and "=" not in cursor and "+" not in cursor and "/" not in cursor
    accepts(cursor)


@pytest.mark.parametrize(
    "cursor",
    [
        "",
        "x" * 1001,
        "not base64 at all!!",
        "////",
        "é",
        base64.urlsafe_b64encode(b"not json").decode(),
        base64.urlsafe_b64encode(b'["a","b"]').decode(),
        base64.urlsafe_b64encode(b"\xff\xfe").decode(),
        raw_cursor({"v": 1}),
        raw_cursor({"v": 2, "q": "x", "s": "1", "t": "2"}),
        raw_cursor({"v": 1, "q": "wrong", "s": "1", "t": "2"}),
    ],
)
def test_a_malformed_or_foreign_cursor_is_a_clean_tool_error(cursor):
    with pytest.raises(ToolError, match="Invalid cursor"):
        accepts(cursor)


def test_a_cursor_for_another_query_is_refused_whatever_its_content():
    for other in ({"tool": "search_files", "project_id": "beta"}, {"tool": "search_findings", "project_id": "alpha"}):
        with pytest.raises(ToolError, match="Invalid cursor"):
            accepts(good_cursor(scope=other))
    with pytest.raises(ToolError, match="Invalid cursor"):
        accepts(good_cursor("size"), sort="timestamp")
    with pytest.raises(ToolError, match="Invalid cursor"):  # same query, other direction
        ORDER.keyset(None, False, good_cursor(), scope=SCOPE).apply(Where())


def scoped(value_s, value_t, sort="timestamp"):
    ks = keyset(sort)
    return raw_cursor({"v": 1, "q": ks.scope_id, "s": value_s, "t": value_t})


@pytest.mark.parametrize(
    ("sort", "sort_value", "tie_value"),
    [
        ("timestamp", "yesterday", str(U1)),
        ("timestamp", "2026-01-01T00:00:00", str(U1)),  # no zone
        ("timestamp", T1.isoformat(), "not-a-uuid"),
        ("size", "5; DROP TABLE x", str(U1)),
        ("size", "1.5", str(U1)),
        ("size", "", str(U1)),
        ("size", "5", "' OR 1=1 --"),
        ("name", "x" * 2001, str(U1)),
    ],
)
def test_a_cursor_with_a_value_of_the_wrong_kind_is_refused_not_passed_to_sql(sort, sort_value, tie_value):
    with pytest.raises(ToolError, match="Invalid cursor"):
        accepts(scoped(sort_value, tie_value, sort), sort=sort)


def test_a_cursor_with_non_string_values_is_refused():
    ks = keyset()
    for s, t in ((5, str(U1)), (T1.isoformat(), None), (["x"], str(U1))):
        with pytest.raises(ToolError, match="Invalid cursor"):
            accepts(raw_cursor({"v": 1, "q": ks.scope_id, "s": s, "t": t}))


def test_a_tampered_but_well_formed_value_only_moves_the_position_and_stays_a_parameter():
    where = keyset("name", cursor=scoped("zzz'; DROP TABLE x; --", str(U1), "name")).apply(Where())
    assert "DROP" not in where.sql()
    assert "zzz'; DROP TABLE x; --" in where.params.values()


def test_the_scope_id_ignores_dict_order_and_separates_different_filters():
    a = ORDER.keyset(None, True, None, scope={"x": 1, "y": 2}).scope_id
    b = ORDER.keyset(None, True, None, scope={"y": 2, "x": 1}).scope_id
    c = ORDER.keyset(None, True, None, scope={"x": 1, "y": 3}).scope_id
    assert a == b != c


# --- count and group_by -----------------------------------------------------------------------------------------


def test_count_rows_runs_a_parameterised_count():
    cur = FakeCursor([[(42,)]])
    where = Where().add("fe.project_id = {}", "alpha")
    assert count_rows(cur, "FROM files_enriched fe", where) == 42
    assert cur.executed == [("SELECT count(*) FROM files_enriched fe WHERE (fe.project_id = %(p0)s)", {"p0": "alpha"})]


def test_count_rows_of_nothing_is_zero():
    assert count_rows(FakeCursor([[]]), "FROM t", Where()) == 0


ALLOWED = {"source": "fe.source", "project_id": "fe.project_id", "extension": "fe.extension"}


def test_group_counts_groups_by_allowlisted_expressions_only():
    cur = FakeCursor([[("host://a", "exe", 7), ("host://b", "dll", 2)]])
    rows, truncated = group_counts(
        cur, "FROM files_enriched fe", Where().add("fe.size > {}", 1), ["source", "extension"], ALLOWED
    )
    assert rows == [("host://a", "exe", 7), ("host://b", "dll", 2)] and not truncated
    sql, params = cur.executed[0]
    assert sql == (
        "SELECT fe.source, fe.extension, count(*) AS n FROM files_enriched fe WHERE (fe.size > %(p0)s) "
        "GROUP BY 1, 2 ORDER BY n DESC, 1, 2 LIMIT %(group_limit)s"
    )
    assert params == {"p0": 1, "group_limit": 201}


def test_group_counts_reports_when_there_are_more_groups_than_the_cap():
    cur = FakeCursor([[(f"s{i}", 100 - i) for i in range(4)]])
    rows, truncated = group_counts(cur, "FROM t", Where(), ["source"], ALLOWED, max_groups=3)
    assert len(rows) == 3 and truncated


@pytest.mark.parametrize(
    "bad",
    [
        ["password"],
        ["source", "nope"],
        ["fe.source"],
        ["source; DROP TABLE x"],
        ["source", "project_id", "extension", "source2"],
    ],
)
def test_group_counts_rejects_names_outside_the_allowlist_before_running_anything(bad):
    cur = FakeCursor([])
    with pytest.raises(ToolError, match="group_by"):
        group_counts(cur, "FROM t", Where(), bad, ALLOWED, max_columns=3)
    assert cur.executed == []


def test_group_counts_needs_a_column():
    with pytest.raises(ToolError, match="at least one"):
        group_counts(FakeCursor([]), "FROM t", Where(), [], ALLOWED)
    with pytest.raises(ToolError, match="at least one"):
        group_counts(FakeCursor([]), "FROM t", Where(), None, ALLOWED)


def test_group_counts_drops_a_repeated_column():
    cur = FakeCursor([[("a", 1)]])
    group_counts(cur, "FROM t", Where(), ["source", "source"], ALLOWED)
    assert cur.executed[0][0].startswith("SELECT fe.source, count(*) AS n FROM t")


def test_the_module_still_serves_read_connection():
    assert db.read_connection is not None


# --- the caller's Where is never changed -------------------------------------------------------------------------


def test_fetch_page_leaves_the_callers_where_alone_so_the_count_ignores_the_cursor():
    where = Where().add("fe.project_id = {}", "alpha")
    before = (where.sql(), dict(where.params))
    first, _ = run([(U1, "a", T2, U1), (U2, "b", T1, U2), (U3, "c", T1, U3)], keyset())
    cur = FakeCursor([[(U3, "c", T1, U3)]])
    fetch_page(cur, SELECT, where, keyset(cursor=first.next_cursor), 2)
    assert "<" in cur.executed[0][0]  # the page query did apply the cursor
    assert (where.sql(), dict(where.params)) == before
    count = FakeCursor([[(9,)], [(9,)]])
    count_rows(count, "FROM files_enriched fe", where)
    count_rows(count, "FROM files_enriched fe", where)
    assert count.executed[0] == count.executed[1]
    assert count.executed[0] == (
        "SELECT count(*) FROM files_enriched fe WHERE (fe.project_id = %(p0)s)",
        {"p0": "alpha"},
    )


def test_keyset_apply_returns_a_new_where():
    where = Where().add("a = {}", 1)
    out = keyset(cursor=good_cursor()).apply(where)
    assert out is not where and len(out.params) == 3 and len(where.params) == 1
    assert keyset().apply(where) is not where


def test_where_copy_is_independent_and_keeps_numbering():
    where = Where().add("a = {}", 1)
    other = where.copy().add("b = {}", 2)
    assert where.params == {"p0": 1} and other.params == {"p0": 1, "p1": 2}
    assert other.sql() == "(a = %(p0)s) AND (b = %(p1)s)"


# --- a literal % would be read as a placeholder ------------------------------------------------------------------


def test_where_add_refuses_a_percent_sign_in_the_condition():
    with pytest.raises(ValueError, match="must not contain '%'"):
        Where().add("fe.path ILIKE '%x%'")
    with pytest.raises(ValueError, match="must not contain '%'"):
        Where().add("fe.path ILIKE {} OR fe.path LIKE '100%'", "a")


def test_a_percent_sign_in_a_value_is_fine():
    assert Where().contains("fe.path", "100%").params == {"p0": "%100\\%%"}


def test_fetch_page_count_rows_and_group_counts_refuse_a_percent_sign_in_their_sql():
    cur = FakeCursor([])
    with pytest.raises(ValueError, match="must not contain '%'"):
        fetch_page(cur, "SELECT fe.path FROM files_enriched fe WHERE fe.path LIKE '%x'", Where(), keyset(), 2)
    with pytest.raises(ValueError, match="must not contain '%'"):
        count_rows(cur, "FROM t WHERE x LIKE '%x'", Where())
    with pytest.raises(ValueError, match="must not contain '%'"):
        group_counts(cur, "FROM t WHERE x LIKE '%x'", Where(), ["source"], ALLOWED)
    with pytest.raises(ValueError, match="must not contain '%'"):
        group_counts(cur, "FROM t", Where(), ["source"], {"source": "x || '%'"})
    assert cur.executed == []


# --- one sort convention: a name is ascending, '-name' descending, no sort is the tool's default order -------------


@pytest.mark.parametrize(
    ("sort", "default_descending", "column", "descending"),
    [
        (None, True, "fe.timestamp", True),
        (None, False, "fe.timestamp", False),
        ("", True, "fe.timestamp", True),
        ("size", True, "fe.size", False),
        ("size", False, "fe.size", False),
        ("-size", False, "fe.size", True),
        (" -size ", False, "fe.size", True),
        ("-timestamp", False, "fe.timestamp", True),
    ],
)
def test_sort_names_are_ascending_and_a_dash_means_descending(sort, default_descending, column, descending):
    ks = ORDER.keyset(sort, default_descending, None, scope=SCOPE)
    assert ks.sort.column == column and ks.descending is descending


def test_an_unknown_sort_is_refused_with_or_without_a_dash():
    for bad in ("nope", "-nope", "--size", "size desc"):
        with pytest.raises(ToolError, match="Unknown sort"):
            ORDER.keyset(bad, True, None, scope=SCOPE)


def test_a_cursor_holds_for_one_sort_and_one_direction():
    cursor = ORDER.keyset("-size", True, None, scope=SCOPE).cursor_for(5, U1)
    ORDER.keyset("-size", True, cursor, scope=SCOPE).apply(Where())
    for other in ("size", "-timestamp", None):
        with pytest.raises(ToolError, match="Invalid cursor"):
            ORDER.keyset(other, True, cursor, scope=SCOPE).apply(Where())
