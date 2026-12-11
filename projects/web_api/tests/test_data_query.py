"""The filters, sorts and pages of the /data lists become SQL over allowed fields only, with every value a literal
(web_api.data.query). test_data_integration.py runs them against Postgres."""

import re
from pathlib import Path

import pytest
from psycopg import sql
from web_api.data.query import (
    MAX_CONDITIONS,
    MAX_DEPTH,
    QueryError,
    Relation,
    TableSpec,
    compile_order_by,
    compile_where,
    rows_query,
    summary_queries,
)
from web_api.data.tables import TABLES, column_type

SPEC = TableSpec(
    "things",
    "public.things",
    "id",
    {"id": "int", "name": "text", "tags": "text[]", "seen": "timestamp", "raw": "json", "key": "bytea"},
    computed={"score": ("t.a + t.b", "int")},
    relations={"views": Relation("public.views", "r.thing_id = t.id", {"username": "text"})},
    nested={"latest": "(SELECT 1)"},
)


def render(composable: sql.Composable) -> str:
    """The SQL as Postgres would get it (literals quoted by psycopg, no connection needed)."""
    return composable.as_string(None)


def where(expr) -> str:
    return render(compile_where(SPEC, expr))


def test_no_filter_matches_everything():
    assert where(None) == where({}) == "TRUE"


def test_operators():
    assert where({"id": {"_gte": 3, "_lt": 9}}) == '((t."id" >= 3::bigint AND t."id" < 9::bigint))'
    assert where({"name": {"_ilike": "%a%"}}) == "((t.\"name\" ILIKE '%a%'))"
    assert where({"name": {"_in": ["a", "b"]}}) == "((t.\"name\" = ANY('{a,b}'::text[])))"
    assert where({"name": {"_is_null": False}}) == '((t."name" IS NOT NULL))'
    assert where({"tags": {"_contains": ["x"]}}) == "((t.\"tags\" @> '{x}'::text[]))"
    assert where({"score": {"_gt": 1}}) == "((t.a + t.b > 1::bigint))"


def test_boolean_structure():
    sql_text = where({"_or": [{"id": {"_eq": 1}}, {"_not": {"name": {"_eq": "x"}}}]})
    assert sql_text == '((((t."id" = 1::bigint)) OR (NOT (((t."name" = \'x\'::text))))))'
    assert where({"_and": []}) == "(TRUE)"


def test_a_relation_matches_when_a_related_row_does():
    sql_text = where({"_not": {"views": {"username": {"_eq": "alice"}}}})
    assert (
        'EXISTS (SELECT 1 FROM "public"."views" r WHERE (r.thing_id = t.id) AND ((r."username" = \'alice\'::text)))'
        in sql_text
    )
    assert where({"views": {}}).startswith("(EXISTS (SELECT 1 FROM")


def test_values_are_literals_not_sql():
    """A value can't end the literal: psycopg quotes it, in a list too."""
    sql_text = where({"name": {"_eq": "x'; DROP TABLE things; --"}})
    assert "'x''; DROP TABLE things; --'::text" in sql_text
    assert "'{\"a,b\",c''d}'::text[]" in where({"name": {"_in": ["a,b", "c'd"]}})


@pytest.mark.parametrize(
    "expr",
    [
        {"secret": {"_eq": 1}},  # not a column of the table
        {"id": {"_regex": "."}},  # not an operator
        {"id": {"_eq": None}},
        {"id": {"_eq": {"nested": 1}}},
        {"id": {"_in": "a"}},
        {"id": {"_ilike": "%1%"}},  # text operators on text only
        {"raw": {"_eq": "{}"}},  # JSON is tested for null only
        {"views": {"thing_id": {"_eq": 1}}},  # a related column the relation doesn't list
        {"_and": {"id": {"_eq": 1}}},
        {"id": {}},
        [],
    ],
)
def test_what_is_not_allowed_is_refused(expr):
    with pytest.raises(QueryError):
        compile_where(SPEC, expr)


def test_depth_and_size_are_limited():
    deep: dict = {"id": {"_eq": 1}}
    for _ in range(MAX_DEPTH + 1):
        deep = {"_not": deep}
    with pytest.raises(QueryError, match="deeply"):
        compile_where(SPEC, deep)
    with pytest.raises(QueryError, match="too many"):
        compile_where(SPEC, {"_or": [{"id": {"_eq": i}} for i in range(MAX_CONDITIONS + 1)]})


def test_order_by_ends_with_the_key():
    assert render(compile_order_by(SPEC, [{"name": "desc_nulls_last"}])) == ('t."name" DESC NULLS LAST, t."id" ASC')
    assert render(compile_order_by(SPEC, {"id": "desc"})) == 't."id" DESC'
    for bad in ([{"nope": "asc"}], [{"name": "sideways"}], "name"):
        with pytest.raises(QueryError):
            compile_order_by(SPEC, bad)


def test_rows_query_reads_only_named_fields():
    text = render(rows_query(SPEC, None, None, 10, 20, ["id", "latest"]))
    assert text.startswith('SELECT t."id" AS "id", (SELECT 1) AS "latest" FROM "public"."things" t WHERE TRUE')
    assert text.endswith("LIMIT 10 OFFSET 20")
    with pytest.raises(QueryError):
        rows_query(SPEC, None, None, 10, 0, ["nope"])
    for limit, offset in ((-1, 0), (10**6, 0), (1, -1), (True, 0)):
        with pytest.raises(QueryError):
            rows_query(SPEC, None, None, limit, offset, None)


def test_a_summary_counts_numbers_and_values():
    totals, values = summary_queries(SPEC, None, "id", 5)
    assert 'min(t."id")' in render(totals) and "LIMIT 5" in render(values)
    with pytest.raises(QueryError):
        summary_queries(SPEC, None, "nope", 5)


@pytest.mark.parametrize(
    ("pg_type", "expected"),
    [
        ("character varying(255)", "text"),
        ("character varying(255)[]", "text[]"),
        ("text[]", "text[]"),
        ("timestamp with time zone", "timestamp"),
        ("bigint", "int"),
        ("tsvector", "other"),
    ],
)
def test_column_types(pg_type, expected):
    assert column_type(pg_type) == expected


def test_a_files_findings_count_is_hidden_where_findings_are():
    files = TABLES["files_enriched"]
    assert "findings_total" in files.exclude
    assert "auth.current_projects('findings:List')" in files.spec.computed["findings_count"][0]


def test_each_list_needs_the_permission_its_rows_need_in_the_database():
    """The permission a list asks for is the one the table's row-level security policy reads with (the loop over
    every table of project data in 01-schema.sql)."""
    schema = (Path(__file__).parents[3] / "infra" / "postgres" / "01-schema.sql").read_text()
    policies = {
        table.removeprefix("public."): permission
        for table, permission in re.findall(r"\('([\w.]+)'::regclass, '([\w:]+)', (?:true|false)\)", schema)
    }
    for listed in TABLES.values():
        table = listed.spec.sql_name.removeprefix("public.")
        assert policies.get(table) == listed.permission.value, table
