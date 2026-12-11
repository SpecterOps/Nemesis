"""mcp/filters.py: the shared filter vocabulary and the parameterised SQL it produces."""

from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import TypeAdapter, ValidationError
from web_api.mcp import filters
from web_api.mcp.filters import (
    COOKIES,
    FILE_LISTINGS,
    FILES,
    FINDINGS,
    LOGINS,
    Filters,
    Where,
    apply_filters,
    choose,
    choose_one,
    contains_pattern,
    like_escape,
)

T0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
T1 = T0 + timedelta(days=1)
ALPHA = UUID("00000000-0000-0000-0000-0000000a1fa0")


def built(table, **given):
    where = Where()
    apply_filters(where, Filters(**given), table)
    return where


def test_no_filters_means_no_conditions():
    where = built(FILES)
    assert where.sql() == "TRUE"
    assert where.params == {}
    assert not where


def test_every_filter_on_files_is_one_parameterised_condition():
    where = built(
        FILES,
        project_id=ALPHA,
        source="WS01",
        agent_id="a1",
        path="Users",
        start_time=T0,
        end_time=T1,
        created_after=T0,
    )
    assert where.sql() == (
        "(fe.project_id = %(p0)s) AND (fe.source ILIKE %(p1)s ESCAPE '\\') AND (fe.agent_id = %(p2)s) AND "
        "(fe.path ILIKE %(p3)s ESCAPE '\\') AND (fe.timestamp >= %(p4)s) AND (fe.timestamp <= %(p5)s) AND "
        "(fe.created_at > %(p6)s)"
    )
    assert where.params == {
        "p0": ALPHA,
        "p1": "%WS01%",
        "p2": "a1",
        "p3": "%Users%",
        "p4": T0,
        "p5": T1,
        "p6": T0,
    }


@pytest.mark.parametrize(
    ("table", "expected_column"),
    [(FINDINGS, "f.created_at"), (FILES, "fe.created_at"), (FILE_LISTINGS, "fl.created_at")],
)
def test_created_after_is_exclusive_and_on_the_insert_time(table, expected_column):
    where = built(table, created_after=T0)
    assert where.sql() == f"({expected_column} > %(p0)s)"


def test_findings_reach_project_id_and_source_through_the_file_join_and_path_through_their_own_copy():
    where = built(FINDINGS, project_id=ALPHA, source="s", path="x")
    assert where.sql() == (
        "(fe.project_id = %(p0)s) AND (fe.source ILIKE %(p1)s ESCAPE '\\') AND (f.file_path ILIKE %(p2)s ESCAPE '\\')"
    )


def test_browser_tables_use_their_own_columns():
    assert (
        built(LOGINS, project_id=ALPHA, start_time=T0).sql() == "(l.project_id = %(p0)s) AND (l.date_created >= %(p1)s)"
    )
    assert built(COOKIES, agent_id="a").sql() == "(c.agent_id = %(p0)s)"


@pytest.mark.parametrize(
    ("table", "given", "named"),
    [
        (LOGINS, {"path": "x"}, "path"),
        (COOKIES, {"created_after": T0}, "created_after"),
        (FILE_LISTINGS, {"agent_id": "a"}, "agent_id"),
        (LOGINS, {"path": "x", "created_after": T0}, "path, created_after"),
    ],
)
def test_a_filter_the_table_does_not_have_is_an_error_naming_what_it_supports(table, given, named):
    with pytest.raises(ToolError) as e:
        built(table, **given)
    assert named in str(e.value)
    assert table.name in str(e.value)
    assert "supports" in str(e.value)


def test_values_never_reach_the_sql_text():
    nasty = "x'; DROP TABLE files_enriched; --"
    where = built(FILES, source=nasty, path=nasty, agent_id=nasty)
    assert "DROP" not in where.sql()
    assert nasty in where.params.values()


def test_like_wildcards_in_a_filter_are_literal():
    assert like_escape("100%_done\\") == "100\\%\\_done\\\\"
    assert contains_pattern("a%b_c") == "%a\\%b\\_c%"
    assert built(FILES, source="50%").params["p0"] == "%50\\%%"


def test_blank_text_counts_as_not_given_and_text_is_stripped():
    f = Filters(source="", agent_id="  ", path=" x ")
    assert f.given() == {"path": "x"}


def test_a_time_without_a_zone_is_utc_and_a_zone_is_kept():
    naive = Filters(start_time=datetime(2026, 1, 1, 12, tzinfo=None))  # noqa: DTZ001
    assert naive.start_time == datetime(2026, 1, 1, 12, tzinfo=UTC)
    plus2 = datetime(2026, 1, 1, 12, tzinfo=timezone(timedelta(hours=2)))
    assert Filters(end_time=plus2).end_time == plus2


def test_start_after_end_is_an_error():
    with pytest.raises(ToolError, match="start_time is after end_time"):
        Filters(start_time=T1, end_time=T0)


def test_equal_start_and_end_are_fine():
    assert Filters(start_time=T0, end_time=T0).given() == {"start_time": T0, "end_time": T0}


def test_where_numbers_parameters_in_order_across_fragments():
    where = Where().add("a = {} AND b > {}", 1, 2).add("c = ANY({})", [1, 2])
    assert where.sql() == "(a = %(p0)s AND b > %(p1)s) AND (c = ANY(%(p2)s))"
    assert where.params == {"p0": 1, "p1": 2, "p2": [1, 2]}


def test_where_refuses_a_placeholder_count_that_does_not_match():
    with pytest.raises(ValueError, match="placeholders"):
        Where().add("a = {} AND b = {}", 1)
    with pytest.raises(ValueError, match="placeholders"):
        Where().add("a = 1", 1)


def test_where_helpers():
    where = Where().equals("fe.project", "p").contains("fe.path", "a_b").any_of("f.category", ["credential", "pii"])
    assert where.sql() == (
        "(fe.project = %(p0)s) AND (fe.path ILIKE %(p1)s ESCAPE '\\') AND (f.category = ANY(%(p2)s))"
    )
    assert where.params == {"p0": "p", "p1": "%a\\_b%", "p2": ["credential", "pii"]}


@pytest.mark.parametrize("column", ["x; DROP", "a b", "A", "fe.path)", "", "a.b.c", "1a"])
def test_where_helpers_refuse_anything_that_is_not_a_column_name(column):
    with pytest.raises(ValueError, match="Not a column name"):
        Where().equals(column, 1)
    with pytest.raises(ValueError, match="Not a column name"):
        Where().contains(column, "x")


def test_an_empty_any_of_matches_nothing_by_parameter_not_by_text():
    where = Where().any_of("f.category", [])
    assert where.params == {"p0": []}


def test_choose_accepts_allowed_names_drops_duplicates_and_keeps_order():
    assert choose(["b", "a", "b"], {"a", "b", "c"}, "group_by") == ["b", "a"]
    assert choose(None, {"a"}, "group_by") == []


def test_choose_rejects_a_name_outside_the_allowlist_and_lists_the_valid_ones():
    with pytest.raises(ToolError) as e:
        choose(["a", "password; DROP TABLE x"], {"a", "b"}, "group_by")
    message = str(e.value)
    assert "Unknown group_by" in message and "a, b" in message


def test_choose_does_not_echo_a_long_value_in_full():
    with pytest.raises(ToolError) as e:
        choose(["x" * 500], {"a"}, "include")
    assert len(str(e.value)) < 200


def test_choose_enforces_a_maximum_count():
    with pytest.raises(ToolError, match="at most 2"):
        choose(["a", "b", "c"], {"a", "b", "c"}, "group_by", max_count=2)


def test_choose_one_uses_the_default_for_nothing_and_checks_the_rest():
    assert choose_one(None, {"a", "b"}, "sort", "a") == "a"
    assert choose_one("", {"a", "b"}, "sort", "a") == "a"
    assert choose_one("b", {"a", "b"}, "sort", "a") == "b"
    with pytest.raises(ToolError, match="Unknown sort"):
        choose_one("c", {"a", "b"}, "sort", "a")


def test_the_shared_parameter_types_describe_themselves_briefly():
    for name in (
        "ProjectId",
        "Source",
        "AgentId",
        "PathLike",
        "StartTime",
        "EndTime",
        "CreatedAfter",
        "Limit",
        "Cursor",
    ):
        meta = getattr(filters, name).__metadata__[0]
        assert 0 < len(meta.description) < 100, name


def test_like_escape_is_the_file_browsers_function_not_a_copy():
    from web_api import file_browser_routes

    assert like_escape is file_browser_routes._like_escape


@pytest.mark.parametrize("blank", [None, "", "  "])
def test_a_blank_project_id_is_not_given(blank):
    assert TypeAdapter(filters.ProjectId).validate_python(blank) is None


def test_a_project_id_must_be_a_uuid():
    adapter = TypeAdapter(filters.ProjectId)
    assert adapter.validate_python(str(ALPHA)) == ALPHA
    with pytest.raises(ValidationError):
        adapter.validate_python("alpha")
