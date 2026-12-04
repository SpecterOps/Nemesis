"""module_runner and stress_test: Click commands with the same arguments as before."""

import json

from click.testing import CliRunner
from nemesis_cli import module_runner, stress_test


def test_module_runner_runs_the_analyzer(tmp_path, monkeypatch):
    module = tmp_path / "mod"
    module.mkdir()
    (module / "analyzer.py").write_text("")
    target = tmp_path / "sample.bin"
    target.write_bytes(b"x")
    seen = {}

    def fake_run(module_path, target_file, use_uv):
        seen.update(module_path=module_path, target_file=target_file, use_uv=use_uv)
        return {"ok": True}

    monkeypatch.setattr(module_runner, "run_analyzer", fake_run)
    monkeypatch.setattr(module_runner, "install_uv_dependencies", lambda path: (_ for _ in ()).throw(AssertionError))
    result = CliRunner().invoke(module_runner.main, [str(module), str(target), "--no-uv"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == {"ok": True}
    assert seen == {"module_path": module.resolve(), "target_file": target.resolve(), "use_uv": False}


def test_module_runner_installs_dependencies_unless_skipped(tmp_path, monkeypatch):
    module = tmp_path / "mod"
    module.mkdir()
    (module / "analyzer.py").write_text("")
    target = tmp_path / "f"
    target.write_text("x")
    installs: list = []
    monkeypatch.setattr(module_runner, "install_uv_dependencies", lambda path: installs.append(path) or True)
    monkeypatch.setattr(module_runner, "run_analyzer", lambda *a, **k: {"r": 1})
    assert CliRunner().invoke(module_runner.main, [str(module), str(target)]).exit_code == 0
    assert CliRunner().invoke(module_runner.main, [str(module), str(target), "--skip-deps"]).exit_code == 0
    assert installs == [module.resolve()]


def test_module_runner_rejects_bad_paths(tmp_path):
    target = tmp_path / "f"
    target.write_text("x")
    missing = CliRunner().invoke(module_runner.main, [str(tmp_path / "nope"), str(target)])
    assert missing.exit_code == 2 and "does not exist" in missing.output
    as_dir = CliRunner().invoke(module_runner.main, [str(tmp_path), str(tmp_path)])
    assert as_dir.exit_code == 2 and "is a directory" in as_dir.output
    no_analyzer = CliRunner().invoke(module_runner.main, [str(tmp_path), str(target), "--no-uv"])
    assert no_analyzer.exit_code == 1


def test_module_runner_failed_analysis_exits_1(tmp_path, monkeypatch):
    module = tmp_path / "mod"
    module.mkdir()
    (module / "analyzer.py").write_text("")
    target = tmp_path / "f"
    target.write_text("x")
    monkeypatch.setattr(module_runner, "run_analyzer", lambda *a, **k: None)
    assert CliRunner().invoke(module_runner.main, [str(module), str(target), "--no-uv"]).exit_code == 1


def test_stress_test_arguments(tmp_path, monkeypatch):
    sample = tmp_path / "f"
    sample.write_text("x")
    made = []

    class Fake:
        def __init__(self, file_path, num, base_url, token, project):
            made.append((file_path, num, base_url, token, project))

        async def run_stress_test(self):
            return None

        def print_results(self):
            return None

    monkeypatch.setattr(stress_test, "APIStressTest", Fake)
    common = ["--project", "p", "--token", "nem_t"]
    assert CliRunner().invoke(stress_test.main, [str(sample), "3", *common]).exit_code == 0
    args = [str(sample), "2", "--base-url", "https://n.local", "--project", "p"]
    assert CliRunner().invoke(stress_test.main, args, env={"NEMESIS_API_TOKEN": "nem_env"}).exit_code == 0
    assert made == [
        (str(sample), 3, "https://localhost", "nem_t", "p"),
        (str(sample), 2, "https://n.local", "nem_env", "p"),
    ]
    # No token, no run
    monkeypatch.delenv("NEMESIS_API_TOKEN", raising=False)
    assert CliRunner().invoke(stress_test.main, [str(sample), "3", "--project", "p"]).exit_code == 2


def test_stress_test_rejects_bad_arguments(tmp_path):
    sample = tmp_path / "f"
    sample.write_text("x")
    assert CliRunner().invoke(stress_test.main, [str(tmp_path / "nope"), "3"]).exit_code == 2
    assert CliRunner().invoke(stress_test.main, [str(sample), "0"]).exit_code == 2
    assert CliRunner().invoke(stress_test.main, [str(sample), "many"]).exit_code == 2
