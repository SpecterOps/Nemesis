"""The dev watcher: `docker compose watch` in the background after a dev start, rebuilding a service when its
dependencies or Dockerfile change (compose.override.yaml's develop.watch rules; code reloads from the bind mounts).

Every start, stop and clean ends the watcher an earlier dev start left. Its pid and log are kept with the checkout's
other state (sizing.override_path's directory), where tools/nemesis-ctl.sh keeps them too, so either tool ends the
other's watcher.
"""

import os
import signal
import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from nemesis_cli.ctl import sizing

PID_NAME = "dev-watch.pid"
LOG_NAME = "dev-watch.log"

# (argv, env, cwd, log) -> pid of the process started in the background
Spawner = Callable[[Sequence[str], Mapping[str, str], Path, Path], int]


def state_dir(project_dir: Path, environ: Mapping[str, str]) -> Path:
    return sizing.override_path(project_dir, environ).parent


def subprocess_spawner(argv: Sequence[str], env: Mapping[str, str], cwd: Path, log: Path) -> int:
    with log.open("wb") as out:
        proc = subprocess.Popen(  # noqa: S603  # docker compose, built by compose.compose_base_args
            list(argv),
            env=dict(env),
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            # Its own session: it outlives this command and the terminal's Ctrl-C
            start_new_session=True,
        )
    return proc.pid


def start(argv: Sequence[str], env: Mapping[str, str], project_dir: Path, spawner: Spawner) -> Path:
    """Run ARGV (`docker compose ... watch --no-up`) in the background; return its log's path."""
    directory = state_dir(project_dir, env)
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / LOG_NAME
    pid = spawner(argv, env, project_dir, log)
    (directory / PID_NAME).write_text(f"{pid}\n")
    return log


def _command(pid: int) -> str:
    try:
        proc = subprocess.run(["ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return ""
    return proc.stdout


def stop(project_dir: Path, environ: Mapping[str, str], command: Callable[[int], str] = _command) -> None:
    """End the watcher a dev start left, if it still runs."""
    pid_file = state_dir(project_dir, environ) / PID_NAME
    try:
        text = pid_file.read_text().strip()
    except OSError:
        return
    pid_file.unlink(missing_ok=True)
    # 0 and 1 are never the watcher (kill 0 would signal this process's own group)
    if not text.isdigit() or int(text) <= 1:
        return
    # Only the watcher a dev start ran: the pid may belong to another process by now
    cmd = command(int(text))
    if "compose" in cmd and "watch" in cmd[cmd.index("compose") :]:
        try:
            os.kill(int(text), signal.SIGTERM)
        except OSError:
            pass
