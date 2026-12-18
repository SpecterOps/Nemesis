"""tools/pytest_postgres_required.py: run with `uvx pytest tools/tests` from the repo root. Each test runs pytest in a
subprocess over a throwaway test file, so nothing here needs a database."""

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent

GATED = """
import os
import pytest

pytestmark = pytest.mark.skipif(not os.getenv("FAKE_DSN"), reason="FAKE_DSN (postgres) not set")

def test_database():
    assert True
"""
UNGATED_SKIP = """
import pytest

@pytest.mark.skip(reason="not ready")
def test_other():
    pass

def test_plain():
    pass
"""
XFAIL = """
import os
import pytest

pytestmark = pytest.mark.skipif(not os.getenv("FAKE_DSN"), reason="FAKE_DSN (postgres) not set")

@pytest.mark.xfail(strict=True, reason="a known limitation on postgres")
def test_known_limitation():
    assert False, "postgres says no"
"""
PLAIN = """
def test_plain():
    pass
"""


def run(tmp_path: Path, source: str, *, required: bool, env: dict[str, str] | None = None, plugin: bool = True):
    (tmp_path / "test_sample.py").write_text(textwrap.dedent(source))
    environ = {k: v for k, v in os.environ.items() if k not in {"NEMESIS_TEST_POSTGRES_REQUIRED", "FAKE_DSN"}}
    environ.update({"PYTHONPATH": str(TOOLS), "PYTEST_ADDOPTS": ""} | (env or {}))
    if required:
        environ["NEMESIS_TEST_POSTGRES_REQUIRED"] = "1"
    args = [sys.executable, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", str(tmp_path / "test_sample.py")]
    if plugin:
        args[3:3] = ["-p", "pytest_postgres_required"]
    return subprocess.run(args, capture_output=True, text=True, env=environ, cwd=tmp_path, check=False)


def test_a_database_test_that_skips_still_skips_without_the_switch(tmp_path):
    result = run(tmp_path, GATED, required=False)
    assert result.returncode == 0, result.stdout
    assert "1 skipped" in result.stdout


def test_a_database_test_that_skips_fails_with_the_switch(tmp_path):
    result = run(tmp_path, GATED, required=True)
    assert result.returncode == 1, result.stdout
    assert "1 error" in result.stdout or "1 failed" in result.stdout
    assert "a database test was skipped" in result.stdout


def test_a_database_test_that_runs_passes_with_the_switch(tmp_path):
    result = run(tmp_path, GATED, required=True, env={"FAKE_DSN": "x"})
    assert result.returncode == 0, result.stdout
    assert "1 passed" in result.stdout


def test_a_skip_for_another_reason_is_left_alone_but_no_database_test_fails_the_run(tmp_path):
    result = run(tmp_path, UNGATED_SKIP, required=True)
    assert result.returncode == 1, result.stdout
    assert "no collected test needs a PostgreSQL database" in result.stdout
    assert "1 skipped" in result.stdout


def test_a_project_without_database_tests_fails_the_run_with_the_switch(tmp_path):
    assert run(tmp_path, PLAIN, required=True).returncode == 1
    assert run(tmp_path, PLAIN, required=False).returncode == 0


def test_the_plugin_is_inert_when_not_loaded(tmp_path):
    result = run(tmp_path, GATED, required=True, plugin=False)
    assert result.returncode == 0, result.stdout
    assert "1 skipped" in result.stdout


def test_an_expected_failure_of_a_database_test_is_not_a_skip(tmp_path):
    result = run(tmp_path, XFAIL, required=True, env={"FAKE_DSN": "x"})
    assert result.returncode == 0, result.stdout
    assert "1 xfailed" in result.stdout


@pytest.mark.parametrize("value", ["0", "", "no"])
def test_other_values_of_the_switch_do_nothing(tmp_path, value):
    result = run(tmp_path, GATED, required=False, env={"NEMESIS_TEST_POSTGRES_REQUIRED": value})
    assert result.returncode == 0, result.stdout
