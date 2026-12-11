"""The filters, sorts and pages the web interface asks for, as SQL (web_api.data.routes).

A filter is a small JSON expression, the shape the web interface's list pages build:

    {"_and": [{"severity": {"_gte": 7}}, {"_not": {"files_view_histories": {"username": {"_eq": "alice"}}}}]}

- `_and` / `_or` take a list of filters, `_not` one;
- a column takes operators on its value: _eq _neq _gt _gte _lt _lte _in _nin _is_null _like _ilike _contains;
- a relation (TableSpec.relations) takes a filter on its own columns, and matches when a related row does.

Every column and relation must be one the table lists (TableSpec), every value is sent as a query parameter cast to
the column's type, and filters are limited in depth and size. The query runs as the caller (web_api.db.user_db):
the database's row-level security decides which rows exist for them, so a filter can only narrow that further.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, LiteralString

from psycopg import sql

MAX_DEPTH = 8
MAX_CONDITIONS = 200
MAX_IN_VALUES = 2000
MAX_LIMIT = 2000

# Column type -> the Postgres type a value is cast to
PG_TYPES: dict[str, LiteralString] = {
    "text": "text",
    "int": "bigint",
    "float": "double precision",
    "bool": "boolean",
    "timestamp": "timestamptz",
    "uuid": "uuid",
    "bytea": "bytea",
    "json": "jsonb",
    "text[]": "text[]",
    "other": "text",  # read only: not filtered or compared
}

_COMPARE: dict[str, LiteralString] = {"_eq": "=", "_neq": "<>", "_gt": ">", "_gte": ">=", "_lt": "<", "_lte": "<="}
_TEXT_MATCH: dict[str, LiteralString] = {"_like": "LIKE", "_ilike": "ILIKE"}
_DIRECTIONS: dict[str, LiteralString] = {
    "asc": "ASC",
    "desc": "DESC",
    "asc_nulls_first": "ASC NULLS FIRST",
    "asc_nulls_last": "ASC NULLS LAST",
    "desc_nulls_first": "DESC NULLS FIRST",
    "desc_nulls_last": "DESC NULLS LAST",
}


class QueryError(ValueError):
    """A filter, sort or page the table doesn't allow (answered with 400)."""


@dataclass(frozen=True)
class Relation:
    """Rows of another table related to a row of this one: `join` is SQL over the aliases `t` (this table) and `r`
    (the related table), e.g. "r.object_id = t.object_id"."""

    table: str  # schema-qualified SQL name
    join: LiteralString
    columns: Mapping[str, str]  # filterable columns of the related table -> type


@dataclass(frozen=True)
class TableSpec:
    """A table the web interface lists. `columns` are read, filtered and sorted as they are; `computed` are SQL
    expressions over the alias `t`, read and sorted (and filtered) like columns; `nested` are SQL expressions that
    produce JSON, only read."""

    name: str  # the API's name, e.g. chromium_logins
    sql_name: str  # schema-qualified, e.g. chromium.logins
    key: str
    columns: Mapping[str, str]
    computed: Mapping[str, tuple[LiteralString, str]] = field(default_factory=dict)  # name -> (SQL, type)
    relations: Mapping[str, Relation] = field(default_factory=dict)
    nested: Mapping[str, LiteralString] = field(default_factory=dict)
    default_columns: tuple[str, ...] | None = None  # read when the request names none (default: every column)

    def column_type(self, name: str) -> str | None:
        if name in self.columns:
            return self.columns[name]
        if name in self.computed:
            return self.computed[name][1]
        return None

    def column_sql(self, name: str) -> sql.Composable:
        if name in self.computed:
            return sql.SQL(self.computed[name][0])
        return sql.SQL("t.") + sql.Identifier(name)


def _table_sql(sql_name: str) -> sql.Composable:
    return sql.SQL(".").join(sql.Identifier(part) for part in sql_name.split("."))


def _scalar(name: str, op: str, value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)):
        return value
    raise QueryError(f"{name} {op} takes a text, number or true/false value")


class _Compiler:
    def __init__(self) -> None:
        self.conditions = 0

    def where(
        self,
        expr: Any,
        columns: Mapping[str, str],
        column_sql: Any,
        relations: Mapping[str, Relation],
        depth: int = 0,
    ) -> sql.Composable:
        if depth > MAX_DEPTH:
            raise QueryError("the filter is nested too deeply")
        if not isinstance(expr, dict):
            raise QueryError("a filter is an object")
        parts: list[sql.Composable] = []
        for key, value in expr.items():
            self.conditions += 1
            if self.conditions > MAX_CONDITIONS:
                raise QueryError("the filter has too many conditions")
            if key in ("_and", "_or"):
                if not isinstance(value, list):
                    raise QueryError(f"{key} takes a list")
                subs = [self.where(v, columns, column_sql, relations, depth + 1) for v in value]
                if not subs:
                    parts.append(sql.SQL("TRUE"))
                else:
                    joiner = sql.SQL(" AND " if key == "_and" else " OR ")
                    parts.append(sql.SQL("(") + joiner.join(subs) + sql.SQL(")"))
            elif key == "_not":
                parts.append(
                    sql.SQL("NOT (") + self.where(value, columns, column_sql, relations, depth + 1) + sql.SQL(")")
                )
            elif key in relations:
                rel = relations[key]
                inner = self.where(value, rel.columns, lambda name: sql.SQL("r.") + sql.Identifier(name), {}, depth + 1)
                parts.append(
                    sql.SQL("EXISTS (SELECT 1 FROM {} r WHERE ({}) AND {})").format(
                        _table_sql(rel.table), sql.SQL(rel.join), inner
                    )
                )
            elif key in columns:
                parts.append(self.column(key, columns[key], column_sql(key), value))
            else:
                raise QueryError(f"unknown field {key!r}")
        if not parts:
            return sql.SQL("TRUE")
        return sql.SQL("(") + sql.SQL(" AND ").join(parts) + sql.SQL(")")

    def column(self, name: str, type_: str, target: sql.Composable, ops: Any) -> sql.Composable:
        if not isinstance(ops, dict) or not ops:
            raise QueryError(f"{name} takes operators, e.g. {{'_eq': ...}}")
        cast = sql.SQL(PG_TYPES[type_])
        parts: list[sql.Composable] = []
        for op, value in ops.items():
            if type_ in ("json", "other") and op != "_is_null":
                raise QueryError(f"{name} can only be tested with _is_null")
            if op in _COMPARE:
                if value is None:
                    raise QueryError(f"{name} {op} takes a value (use _is_null)")
                literal = sql.Literal(_scalar(name, op, value))
                parts.append(sql.SQL("{} {} {}::{}").format(target, sql.SQL(_COMPARE[op]), literal, cast))
            elif op in ("_in", "_nin"):
                if not isinstance(value, list) or len(value) > MAX_IN_VALUES:
                    raise QueryError(f"{name} {op} takes a list of at most {MAX_IN_VALUES} values")
                values = [_scalar(name, op, v) for v in value]
                expr = sql.SQL("{} = ANY({}::{}[])").format(target, sql.Literal(values), cast)
                parts.append(expr if op == "_in" else sql.SQL("NOT (") + expr + sql.SQL(")"))
            elif op == "_is_null":
                if not isinstance(value, bool):
                    raise QueryError(f"{name} _is_null takes true or false")
                parts.append(sql.SQL("{} IS {}NULL").format(target, sql.SQL("" if value else "NOT ")))
            elif op in _TEXT_MATCH:
                if type_ != "text" or not isinstance(value, str):
                    raise QueryError(f"{name} {op} takes text, on a text field")
                parts.append(sql.SQL("{} {} {}").format(target, sql.SQL(_TEXT_MATCH[op]), sql.Literal(value)))
            elif op == "_contains":
                if type_ != "text[]" or not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                    raise QueryError(f"{name} _contains takes a list of text, on a list field")
                parts.append(sql.SQL("{} @> {}::text[]").format(target, sql.Literal(value)))
            else:
                raise QueryError(f"unknown operator {op!r} on {name}")
        return sql.SQL("(") + sql.SQL(" AND ").join(parts) + sql.SQL(")")


def compile_where(spec: TableSpec, where: Any) -> sql.Composable:
    """SQL for WHERE (over the alias `t`); TRUE for no filter."""
    if where is None or where == {}:
        return sql.SQL("TRUE")
    columns = {name: spec.column_type(name) or "" for name in (*spec.columns, *spec.computed)}
    return _Compiler().where(where, columns, spec.column_sql, spec.relations)


def compile_order_by(spec: TableSpec, order_by: Any) -> sql.Composable:
    """SQL for ORDER BY: the sorts asked for, then the key (so paging is stable)."""
    if order_by is None:
        order_by = []
    if isinstance(order_by, dict):
        order_by = [order_by]
    if not isinstance(order_by, list) or len(order_by) > 10:
        raise QueryError("order_by is a list of at most 10 {field: direction}")
    parts: list[sql.Composable] = []
    named: set[str] = set()
    for item in order_by:
        if not isinstance(item, dict):
            raise QueryError("order_by is a list of {field: direction}")
        for name, direction in item.items():
            if spec.column_type(name) is None:
                raise QueryError(f"unknown field {name!r}")
            if direction not in _DIRECTIONS:
                raise QueryError(f"unknown direction {direction!r}")
            parts.append(spec.column_sql(name) + sql.SQL(" " + _DIRECTIONS[direction]))
            named.add(name)
    if spec.key not in named:
        parts.append(spec.column_sql(spec.key) + sql.SQL(" ASC"))
    return sql.SQL(", ").join(parts)


def select_list(spec: TableSpec, columns: list[str] | None) -> sql.Composable:
    names = columns if columns else list(spec.default_columns or (*spec.columns, *spec.computed))
    parts: list[sql.Composable] = []
    for name in names:
        if name in spec.nested:
            expr: sql.Composable = sql.SQL(spec.nested[name])
        elif spec.column_type(name) is not None:
            expr = spec.column_sql(name)
        else:
            raise QueryError(f"unknown field {name!r}")
        parts.append(expr + sql.SQL(" AS ") + sql.Identifier(name))
    if not parts:
        raise QueryError("no fields asked for")
    return sql.SQL(", ").join(parts)


def page(limit: Any, offset: Any) -> tuple[int, int]:
    if not isinstance(limit, int) or isinstance(limit, bool) or not 0 <= limit <= MAX_LIMIT:
        raise QueryError(f"limit is a whole number from 0 to {MAX_LIMIT}")
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise QueryError("offset is a whole number, at least 0")
    return limit, offset


def rows_query(
    spec: TableSpec, where: Any, order_by: Any, limit: Any, offset: Any, columns: list[str] | None
) -> sql.Composed:
    limit, offset = page(limit, offset)
    return sql.SQL("SELECT {} FROM {} t WHERE {} ORDER BY {} LIMIT {} OFFSET {}").format(
        select_list(spec, columns),
        _table_sql(spec.sql_name),
        compile_where(spec, where),
        compile_order_by(spec, order_by),
        sql.Literal(limit),
        sql.Literal(offset),
    )


def count_query(spec: TableSpec, where: Any) -> sql.Composed:
    return sql.SQL("SELECT count(*) FROM {} t WHERE {}").format(_table_sql(spec.sql_name), compile_where(spec, where))


def summary_queries(spec: TableSpec, where: Any, column: str, top: int) -> tuple[sql.Composed, sql.Composed]:
    """(totals, top values) of one column over the rows matching WHERE: rows, empty cells (NULL, or '' for text),
    distinct values and, for numbers, min/max/average; then the TOP most common values with their counts."""
    type_ = spec.column_type(column)
    if type_ is None:
        raise QueryError(f"unknown field {column!r}")
    target = spec.column_sql(column)
    empty = (
        sql.SQL("({} IS NULL OR {} = '')").format(target, target)
        if type_ == "text"
        else sql.SQL("{} IS NULL").format(target)
    )
    numeric = type_ in ("int", "float")
    stats = sql.SQL(", min({0}), max({0}), avg({0})::double precision").format(target) if numeric else sql.SQL("")
    base = sql.SQL("FROM {} t WHERE {}").format(_table_sql(spec.sql_name), compile_where(spec, where))
    totals = sql.SQL("SELECT count(*), count(*) FILTER (WHERE {}), count(DISTINCT {}){} {}").format(
        empty, target, stats, base
    )
    values = sql.SQL(
        "SELECT {} AS value, count(*) AS n {} AND NOT {} GROUP BY 1 ORDER BY n DESC, value ASC LIMIT {}"
    ).format(target, base, empty, sql.Literal(top))
    return totals, values
