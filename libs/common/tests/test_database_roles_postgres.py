"""docs/database_roles.md against a real database: every role holds what the doc says, and nothing more.

The doc's matrices are the declared privileges. differences() compares them with what a database grants. Run against
a database set up the bundled way, opt in with NEMESIS_TEST_POSTGRES_URL, a superuser's URL of the `enrichment`
database (the bundled image's bootstrap user). test_db_bootstrap.py checks a database made by common.db_bootstrap the
same way.

The other tests check the comparison itself, with made-up catalogs.
"""

import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from common.db import with_database
from common.db_bootstrap import LLM_DATABASES, OWNER, RUNTIME_ROLES

DOC = Path(__file__).resolve().parents[3] / "docs/database_roles.md"
URL = os.getenv("NEMESIS_TEST_POSTGRES_URL")

PREFIX = "nemesis_"
BUNDLED_ONLY = ("nemesis_exporter", "nemesis_pgbouncer")
# The schema each runtime role may own (with everything in it); no runtime role owns anything else
OWNED_SCHEMAS = {"dapr": "nemesis_dapr", "hdb_catalog": "nemesis_hasura"}
# In each LLM database the agents may call these functions only, owned by the database's role
LLM_FUNCTIONS = {
    "litellm": {"nemesis.spend_totals()"},
    "phoenix": {"nemesis.set_model_pricing(text, double precision, double precision)"},
}
LETTERS = {
    "SELECT": "r",
    "INSERT": "a",
    "UPDATE": "w",
    "DELETE": "d",
    "MAINTAIN": "m",
    "TRUNCATE": "D",
    "REFERENCES": "x",
    "TRIGGER": "t",
}
DOC_LETTERS = "rawdm"
# The chats are one user's each: nemesis_agents sees them through this policy (the user its transaction names), not
# service_access. As pg_get_expr prints the 01-schema.sql policies.
_CHAT_USER = "(user_id = (NULLIF(current_setting('nemesis.chat_user_id'::text, true), ''::text))::uuid)"
_CHAT_SESSION = "(EXISTS ( SELECT 1\n   FROM chat_sessions s\n  WHERE (s.id = chat_messages.session_id)))"
CHAT_POLICIES = {
    "public.chat_sessions": ("chat_owner", ("*", ("nemesis_agents",), _CHAT_USER, _CHAT_USER)),
    "public.chat_messages": ("chat_owner", ("*", ("nemesis_agents",), _CHAT_SESSION, _CHAT_SESSION)),
}


class DocError(ValueError):
    pass


@dataclass
class Declared:
    """What the doc grants. Roles are full names (nemesis_web)."""

    # (object, role, letter, columns): columns is () for the whole table
    tables: set[tuple[str, str, str, tuple[str, ...]]] = field(default_factory=set)
    objects: set[str] = field(default_factory=set)
    functions: dict[str, set[str]] = field(default_factory=dict)
    schemas: dict[str, set[str]] = field(default_factory=dict)
    databases: dict[str, set[str]] = field(default_factory=dict)


@dataclass
class Catalog:
    """What a database grants, read by read_catalog()."""

    tables: set[tuple[str, str, str, tuple[str, ...]]]
    # sequence -> (owning table or None, {(grantee, privilege)})
    sequences: dict[str, tuple[str | None, set[tuple[str, str]]]]
    # table -> (row-level security on, [(policy, command, roles, using, with check)])
    policies: dict[str, tuple[bool, list[tuple[str, str, tuple[str, ...], str | None, str | None]]]]
    # function -> (security definer, trigger, search_path or None, callers but the owner)
    functions: dict[str, tuple[bool, bool, str | None, set[str]]]
    # schema -> (owner, {(grantee, privilege)})
    schemas: dict[str, tuple[str, set[tuple[str, str]]]]
    # database -> (owner, {(grantee, privilege)})
    databases: dict[str, tuple[str, set[tuple[str, str]]]]
    # role -> (superuser, login, other attributes that must be off, memberships)
    roles: dict[str, tuple[bool, bool, tuple[str, ...], set[str]]]
    # (kind, object, schema, owner) of everything a runtime role owns
    owned: set[tuple[str, str, str, str]]


# --- the doc ---


def _rows(doc: str, name: str) -> list[list[str]]:
    match = re.search(rf"<!-- matrix:{name} -->\n(.*?)<!-- /matrix:{name} -->", doc, re.S)
    if not match:
        raise DocError(f"the doc has no {name} matrix")
    lines = [line.strip() for line in match.group(1).strip().splitlines()]
    if len(lines) < 2 or not all(line.startswith("|") and line.endswith("|") for line in lines):
        raise DocError(f"the {name} matrix is not a table")
    return [[cell.strip() for cell in line[1:-1].split("|")] for line in lines[2:]]


def _role(short: str) -> str:
    if not re.fullmatch(r"[a-z]+", short):
        raise DocError(f"{short!r} is not a role")
    return PREFIX + short


def _roles(cell: str) -> set[str]:
    return {_role(short.strip()) for short in cell.split(",") if short.strip()}


def parse_doc(doc: str, *, bundled: bool) -> Declared:
    """The doc's matrices. Without bundled, the roles only the bundled server has are left out."""
    declared = Declared()
    rows = _rows(doc, "tables")
    header = [_role(short) for short in doc_header(doc)]
    column_level: set[tuple[str, str, str]] = set()
    for row in rows:
        if len(row) != len(header) + 1:
            raise DocError(f"{row[0]}: {len(row) - 1} cells, not {len(header)}")
        obj, cells = row[0], row[1:]
        if obj in declared.objects:
            raise DocError(f"{obj} is listed twice")
        declared.objects.add(obj)
        for role, cell in zip(header, cells, strict=True):
            if not re.fullmatch(rf"([{DOC_LETTERS}]\*?)*", cell):
                raise DocError(f"{obj}, {role}: {cell!r} is not made of {DOC_LETTERS} and *")
            for letter, star in re.findall(rf"([{DOC_LETTERS}])(\*?)", cell):
                if star:
                    column_level.add((obj, role, letter))
                else:
                    declared.tables.add((obj, role, letter, ()))
    seen: set[tuple[str, str, str]] = set()
    for obj, short, letter, columns in _rows(doc, "columns"):
        key = (obj, _role(short), letter)
        if key not in column_level:
            raise DocError(f"{obj}, {short}, {letter}: the tables matrix has no {letter}* there")
        if key in seen:
            raise DocError(f"{obj}, {short}, {letter} is listed twice")
        seen.add(key)
        declared.tables.add((*key, tuple(sorted(c.strip() for c in columns.split(",")))))
    if missing := column_level - seen:
        raise DocError(f"no columns for {sorted(missing)}")
    for function, callers in _rows(doc, "functions"):
        declared.functions[function] = _roles(callers)
    for schema, users in _rows(doc, "schemas"):
        declared.schemas[schema] = _roles(users)
    for database, users in _rows(doc, "databases"):
        declared.databases[database] = _roles(users)
    if not bundled:
        declared.tables = {grant for grant in declared.tables if grant[1] not in BUNDLED_ONLY}
        for granted in (declared.functions, declared.schemas, declared.databases):
            for name, roles in list(granted.items()):
                if roles and roles <= set(BUNDLED_ONLY):
                    del granted[name]
                else:
                    granted[name] = roles - set(BUNDLED_ONLY)
    return declared


def doc_header(doc: str) -> list[str]:
    match = re.search(r"<!-- matrix:tables -->\n\|([^\n]*)\|\n", doc)
    if not match:
        raise DocError("the doc has no tables matrix")
    return [cell.strip() for cell in match.group(1).split("|")][1:]


# --- the database ---

_TABLES = """
SELECT format('%s.%s', n.nspname, c.relname),
       CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END, a.privilege_type
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL aclexplode(c.relacl) a
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND a.grantee <> c.relowner AND {user}
"""
_COLUMNS = """
SELECT format('%s.%s', n.nspname, c.relname),
       CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END, a.privilege_type, array_agg(att.attname::text ORDER BY att.attname)
FROM pg_attribute att JOIN pg_class c ON c.oid = att.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL aclexplode(att.attacl) a
WHERE att.attnum > 0 AND NOT att.attisdropped AND a.grantee <> c.relowner AND {user}
GROUP BY 1, 2, 3
"""
_SEQUENCES = """
SELECT format('%s.%s', n.nspname, c.relname),
       (SELECT format('%s.%s', tn.nspname, t.relname) FROM pg_depend d JOIN pg_class t ON t.oid = d.refobjid
        JOIN pg_namespace tn ON tn.oid = t.relnamespace
        WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype IN ('a', 'i')),
       ARRAY(SELECT ARRAY[CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
                          a.privilege_type]
             FROM aclexplode(c.relacl) a WHERE a.grantee <> c.relowner)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'S' AND {user}
"""
_POLICIES = """
SELECT format('%s.%s', n.nspname, c.relname), c.relrowsecurity, p.polname, p.polcmd::text,
       ARRAY(SELECT CASE WHEN r = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(r) END FROM unnest(p.polroles) r ORDER BY 1),
       pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_policy p ON p.polrelid = c.oid
WHERE c.relkind IN ('r', 'p') AND {user}
"""
_FUNCTIONS = """
SELECT format('%s.%s(%s)', n.nspname, p.proname, oidvectortypes(p.proargtypes)), p.prosecdef,
       p.prorettype = 'trigger'::regtype,
       (SELECT substr(s, 13) FROM unnest(p.proconfig) s WHERE s LIKE 'search\\_path=%'),
       ARRAY(SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END
             FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
             WHERE a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner)
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE {user}
  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
                  AND d.deptype = 'e')
"""
_SCHEMAS = """
SELECT n.nspname, pg_get_userbyid(n.nspowner),
       ARRAY(SELECT ARRAY[CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
                          a.privilege_type]
             FROM aclexplode(n.nspacl) a WHERE a.grantee <> n.nspowner)
FROM pg_namespace n WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'
"""
_DATABASES = """
SELECT d.datname, pg_get_userbyid(d.datdba),
       ARRAY(SELECT ARRAY[CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
                          a.privilege_type]
             FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a WHERE a.grantee <> d.datdba)
FROM pg_database d WHERE d.datname <> 'template0'
"""
_ROLES = """
SELECT r.rolname, r.rolsuper, r.rolcanlogin,
       ARRAY(SELECT a FROM (VALUES ('CREATEDB', r.rolcreatedb), ('CREATEROLE', r.rolcreaterole),
                                   ('REPLICATION', r.rolreplication), ('BYPASSRLS', r.rolbypassrls)) v(a, on_)
             WHERE on_),
       ARRAY(SELECT pg_get_userbyid(m.roleid) FROM pg_auth_members m WHERE m.member = r.oid)
FROM pg_roles r WHERE r.rolname = %(owner)s OR r.rolname LIKE 'nemesis\\_%%'
"""
_OWNED = """
SELECT 'relation', format('%s.%s', n.nspname, c.relname), n.nspname, pg_get_userbyid(c.relowner)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname <> 'pg_toast' AND pg_get_userbyid(c.relowner) LIKE 'nemesis\\_%'
UNION ALL
SELECT 'function', format('%s.%s', n.nspname, p.proname), n.nspname, pg_get_userbyid(p.proowner)
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE pg_get_userbyid(p.proowner) LIKE 'nemesis\\_%'
UNION ALL
SELECT 'type', format('%s.%s', n.nspname, t.typname), n.nspname, pg_get_userbyid(t.typowner)
FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE pg_get_userbyid(t.typowner) LIKE 'nemesis\\_%'
UNION ALL
SELECT 'schema', n.nspname, n.nspname, pg_get_userbyid(n.nspowner)
FROM pg_namespace n WHERE pg_get_userbyid(n.nspowner) LIKE 'nemesis\\_%'
"""
# Objects of the application: not PostgreSQL's own, not an extension's
_APPLICATION = (
    "n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema' AND NOT EXISTS (SELECT 1 FROM pg_depend d "
    "WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')"
)
_APPLICATION_FUNCTION = "n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'"


def read_catalog(conn) -> Catalog:
    """What the database of conn (a psycopg connection) grants and who owns what in it."""
    tables: set[tuple[str, str, str, tuple[str, ...]]] = set()
    for obj, grantee, privilege in conn.execute(_TABLES.format(user=_APPLICATION)):
        tables.add((obj, grantee, LETTERS.get(privilege, privilege), ()))
    for obj, grantee, privilege, columns in conn.execute(_COLUMNS.format(user=_APPLICATION)):
        tables.add((obj, grantee, LETTERS.get(privilege, privilege), tuple(columns)))
    sequences = {
        name: (table, {(g, p) for g, p in grants})
        for name, table, grants in conn.execute(_SEQUENCES.format(user=_APPLICATION))
    }
    policies: dict[str, tuple[bool, list]] = {}
    for table, rls, name, command, roles, using, check in conn.execute(_POLICIES.format(user=_APPLICATION)):
        entry = policies.setdefault(table, (rls, []))
        if name is not None:
            entry[1].append((name, command, tuple(roles), using, check))
    functions = {
        name: (definer, trigger, search_path, set(callers))
        for name, definer, trigger, search_path, callers in conn.execute(_FUNCTIONS.format(user=_APPLICATION_FUNCTION))
    }
    schemas = {name: (owner, {(g, p) for g, p in grants}) for name, owner, grants in conn.execute(_SCHEMAS)}
    databases = {name: (owner, {(g, p) for g, p in grants}) for name, owner, grants in conn.execute(_DATABASES)}
    roles = {
        name: (superuser, login, tuple(attributes), set(memberships))
        for name, superuser, login, attributes, memberships in conn.execute(_ROLES, {"owner": OWNER})
    }
    owned = {tuple(row) for row in conn.execute(_OWNED)}
    return Catalog(tables, sequences, policies, functions, schemas, databases, roles, owned)


# --- the comparison ---


def _names(grants) -> list[str]:
    return sorted(" ".join([obj, role, letter, *columns]) for obj, role, letter, columns in grants)


def differences(declared: Declared, catalog: Catalog, *, bundled: bool) -> list[str]:
    """Where the database departs from the doc (empty when it doesn't)."""
    problems: list[str] = []
    runtime = {*RUNTIME_ROLES, *(BUNDLED_ONLY if bundled else ())}

    # Tables, views and their columns: exactly the doc's grants
    extra = {grant for grant in catalog.tables if grant not in declared.tables}
    missing = {grant for grant in declared.tables if grant not in catalog.tables}
    if extra:
        problems.append(f"granted but not in the doc: {_names(extra)}")
    if missing:
        problems.append(f"in the doc but not granted: {_names(missing)}")

    # A sequence is used by exactly the roles that may insert into its table
    inserters: dict[str, set[str]] = {}
    for obj, role, letter, _columns in catalog.tables:
        if letter == "a":
            inserters.setdefault(obj, set()).add(role)
    for sequence, (table, grants) in sorted(catalog.sequences.items()):
        expected = {(role, "USAGE") for role in inserters.get(table or "", set())}
        if grants != expected:
            problems.append(f"sequence {sequence}: {sorted(grants)}, expected {sorted(expected)}")

    # Row-level security: service_access names exactly the services granted the table; project_access is the API's;
    # on the chats, chat_owner is the agents service's
    granted: dict[str, set[str]] = {}
    for obj, role, _letter, _columns in catalog.tables:
        granted.setdefault(obj, set()).add(role)
    for table, (rls, policies) in sorted(catalog.policies.items()):
        services = granted.get(table, set()) - {"nemesis_api"}
        by_name = {name: (command, roles, using, check) for name, command, roles, using, check in policies}
        if table in CHAT_POLICIES:
            name, expected_policy = CHAT_POLICIES[table]
            if not rls or by_name.pop(name, None) != expected_policy:
                problems.append(f"{table}: {name} is not {expected_policy} (row-level security {rls})")
            services -= {"nemesis_agents"}
        if not rls:
            if policies:
                problems.append(f"{table} has policies but no row-level security")
            continue
        if services:
            expected = ("*", tuple(sorted(services)), "true", "true")
            if by_name.get("service_access") != expected:
                problems.append(f"{table}: service_access is {by_name.get('service_access')}, expected {expected}")
        elif "service_access" in by_name:
            problems.append(f"{table}: service_access but no service is granted it")
        for name, (_command, roles, _using, _check) in by_name.items():
            if name == "project_access":
                if roles != ("nemesis_api",) or "nemesis_api" not in granted.get(table, set()):
                    problems.append(f"{table}: project_access is for {roles}")
            elif name != "service_access":
                problems.append(f"{table}: unexpected policy {name}")

    # Functions: the owner's (SECURITY DEFINER) are called by the doc's roles only, with a safe search_path
    for function, (definer, trigger, search_path, callers) in sorted(catalog.functions.items()):
        if definer:
            if not search_path or [p.strip() for p in search_path.split(",")][-1] != "pg_temp":
                problems.append(f"{function} runs as its owner with search_path {search_path!r}")
            if not trigger:
                expected = declared.functions.get(function)
                if expected is None:
                    problems.append(f"{function} runs as its owner and is not in the doc (callers {sorted(callers)})")
                elif callers != expected:
                    problems.append(f"{function}: callers {sorted(callers)}, expected {sorted(expected)}")
                continue
        if function in declared.functions:
            problems.append(f"{function} is in the doc but does not run as its owner")
        if callers - {"PUBLIC"}:
            problems.append(f"{function}: granted to {sorted(callers - {'PUBLIC'})}")
    if missing_functions := set(declared.functions) - set(catalog.functions):
        problems.append(f"in the doc but missing: {sorted(missing_functions)}")

    # Schemas: USAGE for the doc's roles; CREATE for nobody but the owner; the owners
    for schema, (owner, grants) in sorted(catalog.schemas.items()):
        expected = {(role, "USAGE") for role in declared.schemas.get(schema, set())}
        if grants != expected:
            problems.append(f"schema {schema}: {sorted(grants)}, expected {sorted(expected)}")
        wanted_owner = OWNED_SCHEMAS.get(schema)
        if wanted_owner and owner != wanted_owner:
            problems.append(f"schema {schema} is {owner}'s, not {wanted_owner}'s")
    if missing_schemas := set(declared.schemas) - set(catalog.schemas):
        problems.append(f"schemas in the doc but missing: {sorted(missing_schemas)}")

    # Databases: CONNECT for the doc's roles, nothing else for anybody but the owner
    owners = {"enrichment": OWNER, **LLM_DATABASES}
    for database, connecting in sorted(declared.databases.items()):
        if database not in catalog.databases:
            problems.append(f"database {database} is missing")
            continue
        owner, grants = catalog.databases[database]
        expected = {(role, "CONNECT") for role in connecting - {owner}}  # the owner may anyway
        if grants != expected:
            problems.append(f"database {database}: {sorted(grants)}, expected {sorted(expected)}")
        if owner != owners[database]:
            problems.append(f"database {database} is {owner}'s, not {owners[database]}'s")
    if bundled:
        for database in ("postgres", "template1"):
            if database in catalog.databases and catalog.databases[database][1]:
                problems.append(f"database {database}: {sorted(catalog.databases[database][1])}")

    # Roles: the runtime roles exist, log in, and have no power beyond their grants
    found = {name for name in catalog.roles if name.startswith(PREFIX)}
    if found != runtime:
        problems.append(f"roles {sorted(found)}, expected {sorted(runtime)}")
    for name in sorted(found & runtime):
        superuser, login, attributes, memberships = catalog.roles[name]
        expected = ({"pg_monitor"} if name == "nemesis_exporter" else set()) | (set() if bundled else {"rds_iam"})
        if superuser or attributes or not login or memberships != expected:
            problems.append(
                f"role {name}: superuser={superuser} login={login} {list(attributes)} member of {sorted(memberships)}"
            )
    if OWNER in catalog.roles and not bundled:
        superuser, login, attributes, _ = catalog.roles[OWNER]
        if superuser or login:
            problems.append(f"{OWNER} must not log in (superuser={superuser} login={login})")

    # Ownership: a runtime role owns its schema's objects and nothing else
    for kind, obj, schema, owner in sorted(catalog.owned):
        if OWNED_SCHEMAS.get(schema) != owner:
            problems.append(f"{kind} {obj} is {owner}'s")
    return problems


def llm_differences(conn, database: str) -> list[str]:
    """An LLM database: its product's, with one function for the agents and the public schema closed."""
    catalog = read_catalog(conn)
    owner = LLM_DATABASES[database]
    problems = []
    functions = {name: f for name, f in catalog.functions.items() if name.startswith("nemesis.")}
    if set(functions) != LLM_FUNCTIONS[database]:
        problems.append(f"{database}: functions {sorted(functions)}")
    for name, (definer, _trigger, search_path, callers) in functions.items():
        if not definer or callers != {"nemesis_agents"} or not (search_path or "").endswith("pg_temp"):
            problems.append(f"{database}: {name} definer={definer} callers={sorted(callers)} path={search_path}")
    for schema, expected in (("public", set()), ("nemesis", {("nemesis_agents", "USAGE")})):
        schema_owner, grants = catalog.schemas.get(schema, ("", set()))
        if grants != expected:
            problems.append(f"{database}: schema {schema} grants {sorted(grants)}")
        if schema == "nemesis" and schema_owner != owner:
            problems.append(f"{database}: schema nemesis is {schema_owner}'s")
    if granted := {grant for grant in catalog.tables if grant[1] != owner}:
        problems.append(f"{database}: tables granted {_names(granted)}")
    return problems


def behaviour_differences(conn, *, bundled: bool) -> list[str]:
    """What the roles can't do, tried: conn must be a superuser's, to take on each role."""
    import psycopg

    problems = []
    runtime = [*RUNTIME_ROLES, *(BUNDLED_ONLY if bundled else ())]
    refused = (psycopg.errors.InsufficientPrivilege,)
    for role in runtime:
        for statement in (
            "CREATE TABLE public.nemesis_probe ()",
            "CREATE TEMP TABLE nemesis_probe ()",
            "CREATE SCHEMA nemesis_probe",
        ):
            try:
                with conn.transaction(force_rollback=True):
                    conn.execute(f'SET LOCAL ROLE "{role}"')
                    conn.execute(statement)
                problems.append(f"{role} may {statement}")
            except refused:
                pass
    for role in ("nemesis_litellm", "nemesis_phoenix"):
        row = conn.execute("SELECT has_database_privilege(%s, current_database(), 'CONNECT')", (role,)).fetchone()
        if row != (False,):
            problems.append(f"{role} may connect to {conn.info.dbname}")
    if bundled:
        with conn.transaction(force_rollback=True):
            conn.execute("SET LOCAL ROLE nemesis_pgbouncer")
            found = {
                name: conn.execute("SELECT * FROM pgbouncer.user_lookup(%s)", (name,)).fetchall()
                for name in ("nemesis_web", OWNER, "nemesis_pgbouncer", "nobody")
            }
        if len(found["nemesis_web"]) != 1 or not str(found["nemesis_web"][0][1]).startswith("SCRAM-SHA-256$"):
            problems.append(f"pgbouncer's lookup of nemesis_web: {found['nemesis_web']}")
        for name in (OWNER, "nemesis_pgbouncer", "nobody"):
            if found[name]:
                problems.append(f"pgbouncer's lookup of {name} found {found[name]}")
        for statement in (
            "SELECT 1 FROM public.projects",
            "SELECT 1 FROM pg_catalog.pg_shadow",
            "SELECT 1 FROM auth.users",
        ):
            try:
                with conn.transaction(force_rollback=True):
                    conn.execute("SET LOCAL ROLE nemesis_pgbouncer")
                    conn.execute(statement)
                problems.append(f"nemesis_pgbouncer may {statement}")
            except refused:
                pass
    return problems


def database_role_problems(connect: Callable[[str], Any], *, bundled: bool) -> list[str]:
    """Everything above, for the databases connect(name) opens (as a role that sees every catalog)."""
    declared = parse_doc(DOC.read_text(), bundled=bundled)
    with connect("enrichment") as conn:
        problems = differences(declared, read_catalog(conn), bundled=bundled)
        if conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone() == (True,):
            problems += behaviour_differences(conn, bundled=bundled)
    for database in LLM_DATABASES:
        with connect(database) as conn:
            problems += llm_differences(conn, database)
    return problems


# --- the bundled database ---


@pytest.mark.skipif(not URL, reason="NEMESIS_TEST_POSTGRES_URL not set")
def test_a_bundled_database_grants_what_the_doc_says():
    import psycopg

    assert URL is not None
    problems = database_role_problems(
        lambda database: psycopg.connect(with_database(URL, database), autocommit=True), bundled=True
    )
    assert problems == []


# --- the doc and the comparison ---


def test_the_doc_declares_every_runtime_role():
    doc = DOC.read_text()
    assert {_role(short) for short in doc_header(doc)} <= set(RUNTIME_ROLES)
    declared = parse_doc(doc, bundled=True)
    named = {role for _obj, role, *_ in declared.tables}
    named |= {role for roles in (*declared.functions.values(), *declared.schemas.values()) for role in roles}
    named |= {role for roles in declared.databases.values() for role in roles}
    assert named == {*RUNTIME_ROLES, *BUNDLED_ONLY}


def test_without_the_bundled_server_its_roles_are_left_out():
    declared = parse_doc(DOC.read_text(), bundled=False)
    assert "pgbouncer.user_lookup(text)" not in declared.functions and "pgbouncer" not in declared.schemas
    assert not {"nemesis_exporter", "nemesis_pgbouncer"} & declared.databases["enrichment"]
    assert "nemesis_agents" in declared.databases["enrichment"]


SMALL_DOC = """
<!-- matrix:tables -->
| Object | web | hasura |
|---|---|---|
| public.projects | raw | r |
| public.file_tags |  | ra* |
<!-- /matrix:tables -->
<!-- matrix:columns -->
| Object | Role | Privilege | Columns |
|---|---|---|---|
| public.file_tags | hasura | a | tag_name, id |
<!-- /matrix:columns -->
<!-- matrix:functions -->
| Function | Callers |
|---|---|
| auth.current_projects(text) | web |
| pgbouncer.user_lookup(text) | pgbouncer |
<!-- /matrix:functions -->
<!-- matrix:schemas -->
| Schema | USAGE |
|---|---|
| public | hasura, web |
<!-- /matrix:schemas -->
<!-- matrix:databases -->
| Database | CONNECT |
|---|---|
| enrichment | hasura, pgbouncer, web |
<!-- /matrix:databases -->
"""


def test_the_doc_is_read_letter_by_letter_and_column_by_column():
    declared = parse_doc(SMALL_DOC, bundled=True)
    assert declared.tables == {
        ("public.projects", "nemesis_web", "r", ()),
        ("public.projects", "nemesis_web", "a", ()),
        ("public.projects", "nemesis_web", "w", ()),
        ("public.projects", "nemesis_hasura", "r", ()),
        ("public.file_tags", "nemesis_hasura", "r", ()),
        ("public.file_tags", "nemesis_hasura", "a", ("id", "tag_name")),
    }
    assert declared.functions == {
        "auth.current_projects(text)": {"nemesis_web"},
        "pgbouncer.user_lookup(text)": {"nemesis_pgbouncer"},
    }
    assert declared.databases == {"enrichment": {"nemesis_hasura", "nemesis_pgbouncer", "nemesis_web"}}
    assert parse_doc(SMALL_DOC, bundled=False).databases == {"enrichment": {"nemesis_hasura", "nemesis_web"}}


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (("| raw | r |", "| rax | r |"), "is not made of"),
        (("| raw | r |", "| raw |"), "1 cells, not 2"),
        (("|  | ra* |", "|  | ra |"), "has no a\\* there"),
        (("| public.file_tags | hasura | a | tag_name, id |\n", ""), "no columns for"),
        (("<!-- matrix:schemas -->", "<!-- matrix:nothing -->"), "no schemas matrix"),
        (("| public | hasura, web |", "| public | hasura, Web |"), "is not a role"),
    ],
)
def test_a_doc_that_is_not_well_formed_is_refused(change, error):
    with pytest.raises(DocError, match=error):
        parse_doc(SMALL_DOC.replace(*change), bundled=True)


def _catalog(**changes) -> Catalog:
    runtime = {role: (False, True, (), set()) for role in (*RUNTIME_ROLES, *BUNDLED_ONLY)}
    runtime["nemesis_exporter"] = (False, True, (), {"pg_monitor"})
    catalog = Catalog(
        tables={
            ("public.projects", "nemesis_web", "r", ()),
            ("public.projects", "nemesis_web", "a", ()),
            ("public.projects", "nemesis_web", "w", ()),
            ("public.projects", "nemesis_hasura", "r", ()),
            ("public.file_tags", "nemesis_hasura", "r", ()),
            ("public.file_tags", "nemesis_hasura", "a", ("id", "tag_name")),
        },
        sequences={"public.file_tags_id_seq": ("public.file_tags", {("nemesis_hasura", "USAGE")})},
        policies={
            "public.projects": (True, [("service_access", "*", ("nemesis_hasura", "nemesis_web"), "true", "true")]),
            "public.file_tags": (False, []),
        },
        functions={
            "auth.current_projects(text)": (True, False, "pg_catalog, public, pg_temp", {"nemesis_web"}),
            "pgbouncer.user_lookup(text)": (True, False, "pg_catalog, pg_temp", {"nemesis_pgbouncer"}),
            "public.set_project_from_file()": (True, True, "pg_catalog, public, pg_temp", {"PUBLIC"}),
            "public.get_path_parent(text)": (False, False, None, {"PUBLIC"}),
        },
        schemas={"public": ("pg_database_owner", {("nemesis_hasura", "USAGE"), ("nemesis_web", "USAGE")})},
        databases={
            "enrichment": (
                "nemesis",
                {("nemesis_hasura", "CONNECT"), ("nemesis_pgbouncer", "CONNECT"), ("nemesis_web", "CONNECT")},
            ),
            "postgres": ("nemesis", set()),
        },
        roles={"nemesis": (True, True, (), set()), **runtime},
        owned={("schema", "dapr", "dapr", "nemesis_dapr"), ("relation", "dapr.dapr_state", "dapr", "nemesis_dapr")},
    )
    for name, value in changes.items():
        setattr(catalog, name, value)
    return catalog


def test_a_database_that_grants_what_the_doc_says_passes():
    assert differences(parse_doc(SMALL_DOC, bundled=True), _catalog(), bundled=True) == []


def _problems(catalog: Catalog) -> list[str]:
    return differences(parse_doc(SMALL_DOC, bundled=True), catalog, bundled=True)


def test_a_grant_beyond_the_doc_is_reported():
    catalog = _catalog()
    catalog.tables.add(("public.projects", "nemesis_hasura", "d", ()))
    assert _problems(catalog)[0] == "granted but not in the doc: ['public.projects nemesis_hasura d']"


def test_a_missing_grant_and_a_wrong_column_are_reported():
    catalog = _catalog()
    catalog.tables.discard(("public.projects", "nemesis_web", "w", ()))
    catalog.tables.discard(("public.file_tags", "nemesis_hasura", "a", ("id", "tag_name")))
    catalog.tables.add(("public.file_tags", "nemesis_hasura", "a", ("id", "project_id", "tag_name")))
    problems = _problems(catalog)
    assert "granted but not in the doc: ['public.file_tags nemesis_hasura a id project_id tag_name']" in problems
    assert (
        "in the doc but not granted: ['public.file_tags nemesis_hasura a id tag_name', "
        "'public.projects nemesis_web w']" in problems
    )


def test_a_sequence_used_by_a_role_that_cannot_insert_is_reported():
    catalog = _catalog(
        sequences={"public.file_tags_id_seq": ("public.file_tags", {("nemesis_hasura", "USAGE"), ("PUBLIC", "USAGE")})}
    )
    assert _problems(catalog) == [
        (
            "sequence public.file_tags_id_seq: [('PUBLIC', 'USAGE'), ('nemesis_hasura', 'USAGE')], "
            "expected [('nemesis_hasura', 'USAGE')]"
        )
    ]


def test_a_policy_that_names_the_wrong_roles_is_reported():
    catalog = _catalog()
    catalog.policies["public.projects"] = (True, [("service_access", "*", ("nemesis_web",), "true", "true")])
    catalog.policies["public.file_tags"] = (True, [("everyone", "*", ("PUBLIC",), "true", "true")])
    assert _problems(catalog) == [
        "public.file_tags: service_access is None, expected ('*', ('nemesis_hasura',), 'true', 'true')",
        "public.file_tags: unexpected policy everyone",
        (
            "public.projects: service_access is ('*', ('nemesis_web',), 'true', 'true'), "
            "expected ('*', ('nemesis_hasura', 'nemesis_web'), 'true', 'true')"
        ),
    ]


def test_an_owners_function_open_to_others_or_with_an_unsafe_path_is_reported():
    catalog = _catalog()
    catalog.functions["auth.current_projects(text)"] = (True, False, "public", {"PUBLIC", "nemesis_web"})
    catalog.functions["public.seed_yara_rules(uuid)"] = (True, False, "pg_catalog, pg_temp", {"nemesis_enrichment"})
    catalog.functions["public.get_path_parent(text)"] = (False, False, None, {"nemesis_web"})
    assert _problems(catalog) == [
        "auth.current_projects(text) runs as its owner with search_path 'public'",
        "auth.current_projects(text): callers ['PUBLIC', 'nemesis_web'], expected ['nemesis_web']",
        "public.get_path_parent(text): granted to ['nemesis_web']",
        "public.seed_yara_rules(uuid) runs as its owner and is not in the doc (callers ['nemesis_enrichment'])",
    ]


def test_create_on_a_schema_and_temp_on_a_database_are_reported():
    catalog = _catalog()
    catalog.schemas["public"][1].add(("PUBLIC", "CREATE"))
    catalog.databases["enrichment"][1].add(("PUBLIC", "TEMPORARY"))
    catalog.databases["postgres"] = ("nemesis", {("PUBLIC", "CONNECT")})
    problems = _problems(catalog)
    assert problems[0].startswith("schema public: [('PUBLIC', 'CREATE'),")
    assert problems[1].startswith("database enrichment: [('PUBLIC', 'TEMPORARY'),")
    assert problems[2] == "database postgres: [('PUBLIC', 'CONNECT')]"


def test_a_powerful_role_and_an_object_a_service_owns_are_reported():
    catalog = _catalog()
    catalog.roles["nemesis_web"] = (False, True, ("BYPASSRLS",), set())
    catalog.roles["nemesis_hasura"] = (True, True, (), {"nemesis"})
    catalog.owned.add(("relation", "public.files", "public", "nemesis_enrichment"))
    catalog.owned.add(("relation", "dapr.extra", "dapr", "nemesis_hasura"))
    assert _problems(catalog) == [
        "role nemesis_hasura: superuser=True login=True [] member of ['nemesis']",
        "role nemesis_web: superuser=False login=True ['BYPASSRLS'] member of []",
        "relation dapr.extra is nemesis_hasura's",
        "relation public.files is nemesis_enrichment's",
    ]


def test_on_rds_the_roles_log_in_with_iam_and_the_owner_does_not_log_in():
    roles = {role: (False, True, (), {"rds_iam"}) for role in RUNTIME_ROLES}
    roles["nemesis"] = (False, True, (), set())
    roles["nemesis_web"] = (False, True, (), set())
    catalog = _catalog(
        roles=roles, databases={"enrichment": ("nemesis", {("nemesis_hasura", "CONNECT"), ("nemesis_web", "CONNECT")})}
    )
    catalog.functions.pop("pgbouncer.user_lookup(text)")
    assert differences(parse_doc(SMALL_DOC, bundled=False), catalog, bundled=False) == [
        "role nemesis_web: superuser=False login=True [] member of []",
        "nemesis must not log in (superuser=False login=True)",
    ]
