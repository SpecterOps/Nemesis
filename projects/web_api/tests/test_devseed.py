"""The development environment's accounts and example projects (`start dev --seed`)."""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import NAMESPACE_URL, uuid5

from fake_db import FakePool
from web_api.auth import devseed
from web_api.auth.passwords import verify_password


def seeded(results_for_projects):
    """Run seed over: the lock, three queries per account (lookup, upsert, system-role grant) and lead's global grant,
    then RESULTS_FOR_PROJECTS; the queries that ran."""
    results = [[]] * (1 + 3 * len(devseed.DEV_ACCOUNTS) + 1) + results_for_projects
    pool = FakePool(results)
    with pool.connection() as conn:
        devseed.seed(conn)
    return pool.executed


# The id each example project's insert returns
ID_OF = {project.name: uuid5(NAMESPACE_URL, project.name) for project in devseed.DEV_PROJECTS}
NAME_OF = {project_id: name for name, project_id in ID_OF.items()}


def new_projects():
    """Results that make every example project new: its insert returns it, then nothing for the rest."""
    results = []
    for project in devseed.DEV_PROJECTS:
        results.append([(ID_OF[project.name],)])
        results += [[]] * (len(devseed.SWITCHES) + len(project.grants))
    return results


def test_the_development_accounts_are_one_per_system_role_and_lead_each_with_its_name_as_password():
    executed = seeded(new_projects())

    written = [params for sql, params in executed if "INSERT INTO auth.users" in sql]
    assert all(verify_password(password_hash, username) for username, _, password_hash in written)
    # Each holds its system role through a grant, in force at every such start
    system_grants = [params for sql, params in executed if "INSERT INTO auth.grants" in sql and "'system'" in sql]
    assert [(grant["user"], grant["role"]) for grant in system_grants] == [
        ("admin", "Admin"),
        ("support", "Support"),
        ("pm", "Pm"),
        ("manager", "Manager"),
        ("operator", "Operator"),
        ("lead", "Operator"),
    ]
    assert [username for username, _, _ in written] == [grant["user"] for grant in system_grants]
    global_grants = [params for sql, params in executed if "INSERT INTO auth.grants" in sql and "NULL, u.id" in sql]
    assert global_grants == [{"user": "lead", "role": "Lead", "kind": "project"}]


def test_a_development_account_whose_name_is_taken_by_a_single_sign_on_account_is_skipped(monkeypatch):
    monkeypatch.setattr(devseed, "logger", MagicMock())
    results = [[], [(None, "user", True)]]  # admin signs in through the provider
    results += [[]] * (3 * (len(devseed.DEV_ACCOUNTS) - 1) + 1) + new_projects()
    pool = FakePool(results)
    with pool.connection() as conn:
        devseed.seed(conn)

    written = [params[0] for sql, params in pool.executed if "INSERT INTO auth.users" in sql]
    assert "admin" not in written and "support" in written


def test_the_example_projects_cover_running_retention_and_nobody_granted():
    executed = seeded(new_projects())

    projects = {params[0]: params for sql, params in executed if sql.startswith("INSERT INTO projects")}
    active, retention, unassigned = (projects[p.name] for p in devseed.DEV_PROJECTS)
    now = datetime.now(UTC)
    assert retention[2] < retention[3] < now < retention[3] + timedelta(days=retention[4])  # in its retention
    assert active[3] > now and unassigned[3] > now
    grants = [params for sql, params in executed if "INSERT INTO auth.grants" in sql and "%(starts_at)s" in sql]
    by_project = {}
    for grant in grants:
        by_project.setdefault(NAME_OF[grant["project"]], []).append((grant["user"], grant["role"], grant["retained"]))
    assert (
        by_project["example-active"]
        == by_project["example-retention"]
        == [
            ("operator", "Operator", False),
            ("manager", "Manager", False),
            ("pm", "Pm", False),
            ("support", "Support", True),
        ]
    )
    assert "example-unassigned" not in by_project


def test_an_example_project_seeded_before_is_left_as_it_is():
    results = [[]] * len(devseed.DEV_PROJECTS)  # every insert finds its project there
    executed = seeded(results)

    assert not any("auth.project_tools" in sql or "%(starts_at)s" in sql for sql, _ in executed)
    inserts = [sql for sql, _ in executed if sql.startswith("INSERT INTO projects")]
    assert all("ON CONFLICT ((lower(name))) DO NOTHING" in sql and "RETURNING id" in sql for sql in inserts)
