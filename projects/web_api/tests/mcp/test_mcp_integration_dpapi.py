"""get_overview(include=['dpapi']) against a real PostgreSQL: counts only, as nemesis_api under row-level security.

Skipped unless NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL are set (mcp_pg.py says how). The seed adds
DPAPI rows to the harness's two projects (and removes them first thing at teardown): project A holds 5 masterkeys, 2 of
them decrypted, one domain backup key and 2 system credentials; project B holds 2 masterkeys, 1 decrypted, and nothing
else. Key bytes carry a marker that must never appear in a result.
"""

import json

import mcp_pg
import psycopg
import pytest
from mcp_pg import OWNER_URL, needs_postgres

pytestmark = needs_postgres

SECRET = b"KEYMATERIAL-SECRET-MARKER"


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h:
        a, b = str(h.world.a.id), str(h.world.b.id)
        with psycopg.connect(OWNER_URL, autocommit=True) as owner:

            def masterkey(project, n, mtype, source, decrypted):
                owner.execute(
                    "INSERT INTO dpapi.masterkeys (project_id, guid, plaintext_key, masterkey_type, plaintext_source) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (project, f"guid-{h.world.tag}-{project}-{n}", SECRET if decrypted else None, mtype, source),
                )

            masterkey(a, 1, "user", "credential", True)
            masterkey(a, 2, "system", "dpapi_system", True)
            masterkey(a, 3, "user", None, False)
            masterkey(a, 4, "user", None, False)
            masterkey(a, 5, "system_user", None, False)
            masterkey(b, 1, "user", "lsass", True)
            masterkey(b, 2, "user", None, False)
            owner.execute(
                "INSERT INTO dpapi.domain_backup_keys (project_id, guid, key_data) VALUES (%s, %s, %s)",
                (a, f"bbk-{h.world.tag}", SECRET),
            )
            for i in (1, 2):
                owner.execute(
                    "INSERT INTO dpapi.system_credentials (project_id, user_key, machine_key) VALUES (%s, %s, %s)",
                    (a, SECRET + bytes([i]), SECRET),
                )
            try:
                yield h
            finally:
                for table in ("masterkeys", "domain_backup_keys", "system_credentials"):
                    owner.execute(f"DELETE FROM dpapi.{table} WHERE project_id IN (%s, %s)", (a, b))


def dpapi(out):
    return json.loads(out.sections["dpapi"])


A_COUNTS = {
    "masterkeys": 5,
    "decrypted": 2,
    "by_masterkey_type": {"system": 1, "system_user": 1, "user": 3},
    "by_plaintext_source": {"credential": 1, "dpapi_system": 1, "none": 3},
    "domain_backup_keys": 1,
    "system_credentials": 2,
}
B_COUNTS = {
    "masterkeys": 2,
    "decrypted": 1,
    "by_masterkey_type": {"user": 2},
    "by_plaintext_source": {"lsass": 1, "none": 1},
    "domain_backup_keys": 0,
    "system_credentials": 0,
}


def test_an_operator_sees_the_counts_of_its_own_project_only(pg):
    assert dpapi(pg.ok("a", "get_overview", include=["dpapi"])) == A_COUNTS
    assert dpapi(pg.ok("b", "get_overview", include=["dpapi"])) == B_COUNTS


def test_the_project_parameter_and_the_active_project_narrow_never_widen(pg):
    both = pg.ok("mgr_ab", "get_overview", include=["dpapi"])
    assert dpapi(both)["masterkeys"] == 7 and dpapi(both)["system_credentials"] == 2
    assert dpapi(pg.ok("mgr_ab", "get_overview", project_id=str(pg.world.b.id), include=["dpapi"])) == B_COUNTS
    assert dpapi(pg.ok("mgr_ab", "get_overview", active_project=str(pg.world.a.id), include=["dpapi"])) == A_COUNTS
    # another project's name is not found: every count zero, as for any invisible project
    other = dpapi(pg.ok("a", "get_overview", project_id=str(pg.world.b.id), include=["dpapi"]))
    assert other["masterkeys"] == 0 and other["domain_backup_keys"] == 0 and other["system_credentials"] == 0
    token_limited = dpapi(pg.ok("mgr_b", "get_overview", include=["dpapi"]))
    assert token_limited == B_COUNTS


def test_a_caller_in_no_project_sees_zeros(pg):
    counts = dpapi(pg.ok("out", "get_overview", include=["dpapi"]))
    assert counts["masterkeys"] == 0 and counts["by_masterkey_type"] == {} and counts["system_credentials"] == 0


def test_without_credentials_read_the_section_is_left_out_with_a_note(pg):
    out = pg.ok("a_nocreds", "get_overview", include=["dpapi"])
    assert "dpapi" not in out.sections
    assert any("credentials:ViewDpapi" in n for n in out.notes)


def test_no_key_material_is_ever_returned_and_the_default_has_no_dpapi(pg):
    for who in ("a", "mgr_ab", "admin"):
        out = pg.ok(who, "get_overview", include=["dpapi"])
        assert "KEYMATERIAL" not in out.text and SECRET.hex() not in out.text.lower()
    assert "dpapi" not in pg.ok("a", "get_overview").text.replace("enrichment_modules", "")
    assert "dpapi" not in pg.ok("a", "get_overview").sections


def test_an_unknown_section_is_an_error_naming_the_valid_ones(pg):
    out = pg.call("a", "get_overview", include=["keys"])
    assert out.error and "Valid values: dpapi" in out.text
