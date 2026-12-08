import pytest


@pytest.fixture(autouse=True)
def isolated_deployment_state(request, tmp_path, monkeypatch):
    """`start` sizes file-enrichment replicas to the CPUs and writes their override under $XDG_STATE_HOME: keep the
    deployment-command tests independent of the machine (4 CPUs -> 1 replica, the behaviour before replicas) and out
    of the real state directory."""
    monkeypatch.setenv("NEMESIS_CPUS", "4")
    # submit/monitor require a Nemesis API token
    monkeypatch.setenv("NEMESIS_API_TOKEN", "nem_test-token")
    # nemesis-ctl requires the first administrator's password (no public default)
    monkeypatch.setenv("NEMESIS_PASSWORD", "test-password")
    # ... and the user (no default either: env.example sets it)
    monkeypatch.setenv("NEMESIS_USER", "nemesis")
    monkeypatch.delenv("NEMESIS_ENRICHMENT_REPLICAS", raising=False)
    if request.module.__name__.rpartition(".")[2].startswith("test_ctl_"):
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
        # No system-wide nemesis.toml, and no settings from the developer's environment
        monkeypatch.setenv("XDG_CONFIG_DIRS", str(tmp_path / "xdg-system"))
        from nemesis_cli.ctl.settings import ENV_VARS

        for name in ENV_VARS:
            if name != "NEMESIS_ENRICHMENT_REPLICAS":
                monkeypatch.delenv(name, raising=False)
        # The bundled object store (env.example's default), for the test checkouts' minimal .env files
        monkeypatch.setenv("STORAGE_BACKEND", "seaweedfs")
        monkeypatch.setenv("S3_ENDPOINT", "http://seaweedfs:8333")


@pytest.fixture(autouse=True)
def spawned(monkeypatch):
    """The dev watcher (`docker compose watch` in the background): recorded, never run. A pid no process has."""
    recorded: list[tuple[list[str], dict[str, str]]] = []

    def fake_spawner(argv, env, cwd, log):
        recorded.append((list(argv), dict(env)))
        return 2**22 + 1  # above Linux's pid_max default

    from nemesis_cli.ctl import devwatch

    monkeypatch.setattr(devwatch, "subprocess_spawner", fake_spawner)
    return recorded
