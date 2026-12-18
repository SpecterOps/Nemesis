"""Build and run the docker compose commands for start/stop/clean (and status/logs).

Mirrors tools/nemesis-ctl.sh step for step; tests/test_ctl_parity.py runs both against a stub `docker`
and checks they make the same calls and leave the same .env.
"""

import os
import re
import shlex
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml
from nemesis_cli.ctl import daprpki, deploy, devwatch, envfile, health, registry, sizing, tlscert
from nemesis_cli.ctl.config import PROFILES
from nemesis_cli.version import cli_version

ACTIONS = ("start", "stop", "clean")

# Egress proxy users, one per client role (infra/egress-proxy/entrypoint.sh)
EGRESS_PROXY_PASSWORDS = (
    "EGRESS_PROXY_LLM_PASSWORD",
    "EGRESS_PROXY_ALERTING_PASSWORD",
    "EGRESS_PROXY_TITUS_PASSWORD",
    "EGRESS_PROXY_SYMBOLS_PASSWORD",
    "EGRESS_PROXY_SSO_PASSWORD",
    "EGRESS_PROXY_CONNECTORS_PASSWORD",
    "EGRESS_PROXY_STORAGE_PASSWORD",
)

# The database roles' passwords compose puts in a postgresql:// URL (the others are passed as they are)
DB_URL_PASSWORDS = (
    "NEMESIS_AGENTS_DB_PASSWORD",
    "NEMESIS_HASURA_DB_PASSWORD",
    "NEMESIS_LITELLM_DB_PASSWORD",
    "NEMESIS_PHOENIX_DB_PASSWORD",
    "NEMESIS_DAPR_DB_PASSWORD",
    "NEMESIS_EXPORTER_DB_PASSWORD",
)

URL_CREDENTIALS = (
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "RABBITMQ_USER",
    "RABBITMQ_PASSWORD",
    *EGRESS_PROXY_PASSWORDS,
    *DB_URL_PASSWORDS,
)
DEFAULT_WAIT_TIMEOUT = 600  # seconds
WAIT_POLL_INTERVAL = 2.0


class CtlError(Exception):
    """A pre-flight check failed; the message is shown to the operator."""


@dataclass(frozen=True)
class Deployment:
    environment: str  # "dev" | "prod"
    profiles: frozenset[str] = frozenset()
    build: bool = False
    # start only: after `up -d`, wait until every service is healthy/running (or a one-shot exited 0)
    wait: bool = False
    wait_timeout: int = DEFAULT_WAIT_TIMEOUT
    # start only: file-enrichment replicas to run (None: sized to the CPUs; prod only)
    enrichment_replicas: int | None = None
    # Compose override with the extra replicas (set by the Controller)
    replicas_file: Path | None = None
    # The compose variables nemesis.toml sets (see config.settings_environment), and its [secrets]
    settings_env: dict[str, str] = field(default_factory=dict)
    secrets: dict[str, str] = field(default_factory=dict)
    # The bundled SeaweedFS (its compose profile): start runs it only for STORAGE_BACKEND=seaweedfs; stop, clean and
    # the other commands always include it, so its containers and volume go whichever backend was used
    seaweedfs: bool = True
    # PII detection's model service (its compose profile): start runs it only for ENABLE_PII_DETECTION=true; stop,
    # clean and the other commands always include it
    pii_model: bool = True
    # The OCR languages service (its compose profile): start runs it only when OCR is on and TIKA_OCR_LANGUAGES names a
    # language other than English; stop, clean and the other commands always include it
    ocr_languages: bool = True
    # folder-watcher, the mounted folder's (its compose profile): start runs it only for ENABLE_MOUNTED_CONTAINERS=true;
    # stop, clean and the other commands always include it
    mounted_containers: bool = True
    # start/stop/clean: only these services (the names given, then, once the Controller has checked them, with their
    # companions: see select_services); empty for every service
    services: tuple[str, ...] = ()
    # start dev only: web-api writes an account per role, its name as its password (NEMESIS_DEV_ACCOUNTS)
    seed: bool = False

    @property
    def builds(self) -> bool:
        # Dev always builds, to catch local changes
        return self.environment == "dev" or self.build


# (argv, env, cwd, quiet) -> exit status; quiet discards the command's output
Runner = Callable[[Sequence[str], Mapping[str, str], Path, bool], int]


def subprocess_runner(argv: Sequence[str], env: Mapping[str, str], cwd: Path, quiet: bool) -> int:
    output = subprocess.DEVNULL if quiet else None
    try:
        return subprocess.run(list(argv), env=dict(env), cwd=cwd, check=False, stdout=output, stderr=output).returncode
    except FileNotFoundError as e:
        raise CtlError(f"{argv[0]} not found; is it installed and on PATH?") from e


# (argv, env, cwd) -> (exit status, stdout); stderr passes through
Capturer = Callable[[Sequence[str], Mapping[str, str], Path], tuple[int, str]]


def subprocess_capturer(argv: Sequence[str], env: Mapping[str, str], cwd: Path) -> tuple[int, str]:
    try:
        proc = subprocess.run(list(argv), env=dict(env), cwd=cwd, check=False, stdout=subprocess.PIPE, text=True)
    except FileNotFoundError as e:
        raise CtlError(f"{argv[0]} not found; is it installed and on PATH?") from e
    return proc.returncode, proc.stdout


def compose_base_args(d: Deployment, *, for_build: bool) -> tuple[dict[str, str], list[str]]:
    """Environment overrides and the `docker compose ...` prefix (profiles and files) for a deployment."""
    env: dict[str, str] = dict(d.settings_env)
    argv = ["docker", "compose"]
    # Same order as the bash script
    if "monitoring" in d.profiles:
        env["NEMESIS_MONITORING"] = "enabled"
        argv += ["--profile", "monitoring"]
    if "llm" in d.profiles:
        env["NEMESIS_LLM"] = "enabled"
        argv += ["--profile", "llm"]
    if d.seed:
        env["NEMESIS_DEV_ACCOUNTS"] = "true"
    if d.seaweedfs:
        argv += ["--profile", "seaweedfs"]
    if d.pii_model:
        argv += ["--profile", "pii"]
    if d.ocr_languages:
        argv += ["--profile", "ocr"]
    if d.mounted_containers:
        argv += ["--profile", "mounted-containers"]
    if d.environment == "prod":
        argv += ["-f", "compose.yaml"]
        # The production build file is only needed for a build+start
        if for_build:
            argv += ["-f", "compose.prod.build.yaml"]
        if d.replicas_file is not None:
            argv += ["-f", str(d.replicas_file)]
    return env, argv


def action_base_args(action: str, d: Deployment) -> tuple[dict[str, str], list[str]]:
    """compose_base_args for ACTION: a prod build+start adds the production build file."""
    return compose_base_args(d, for_build=action == "start" and d.environment == "prod" and d.build)


def compose_command(action: str, d: Deployment) -> tuple[dict[str, str], list[str]]:
    """The main docker compose command for ACTION (start/stop/clean), for every service or only d.services."""
    env, argv = action_base_args(action, d)
    services = list(d.services)
    # --remove-orphans: containers of services these compose files don't define go too, such as file-enrichment
    # replicas an earlier start ran (with more replicas, or whose override file is gone). Not when only some services
    # are named: those commands leave every other container alone.
    orphans = [] if services else ["--remove-orphans"]
    if action == "start":
        argv += ["up", "--build", "-d"] if d.builds else ["up", "-d"]
        argv += [*orphans, *services]
    elif action == "stop":
        argv += ["down", *orphans, *services]
    elif action == "clean" and services:
        # Their containers and anonymous volumes; Controller.clean then removes the named volumes only they use
        # (`down --volumes SERVICE` would remove every volume of the services it depends on as well)
        argv += ["rm", "--stop", "--force", "--volumes", *services]
    elif action == "clean":
        # --volumes removes the named volumes defined in the compose file
        argv += ["down", "--volumes", "--remove-orphans"]
    else:
        raise ValueError(f"unknown action {action!r}")
    return env, argv


def select_services(named: Sequence[str], defined: Sequence[str]) -> list[str]:
    """Each of NAMED followed by its companions, in the order compose lists DEFINED: its Dapr sidecar (NAME-dapr),
    which runs in its network namespace (network_mode: service:NAME) and must be recreated and stopped with it, and
    its replicas with theirs (NAME-2, NAME-2-dapr, ...: file-enrichment's). Unknown names raise CtlError listing the
    valid ones (like tools/nemesis-ctl.sh select_services)."""
    if unknown := [name for name in named if name not in defined]:
        raise CtlError(
            f"Unknown service(s): {', '.join(unknown)}. The services of this environment and profiles (a profile's "
            f"services need its flag, e.g. --monitoring): {', '.join(sorted(defined))}"
        )
    selected: list[str] = []
    for name in named:
        companion = re.compile(rf"{re.escape(name)}(?:-[0-9]+)?-dapr|{re.escape(name)}-[0-9]+")
        for service in [name, *(s for s in defined if companion.fullmatch(s))]:
            if service not in selected:
                selected.append(service)
    return selected


def owned_volumes(config: Mapping, services: Sequence[str]) -> list[str]:
    """The named volumes (their full names, sorted) that only SERVICES use, of every service in CONFIG (`docker
    compose config` with every profile); external volumes and those no service uses are left out."""
    users: dict[str, set[str]] = {}
    for service, spec in (config.get("services") or {}).items():
        for mount in (spec or {}).get("volumes") or []:
            if isinstance(mount, Mapping) and mount.get("type") == "volume" and mount.get("source"):
                users.setdefault(str(mount["source"]), set()).add(str(service))
    owned = []
    for key, spec in (config.get("volumes") or {}).items():
        spec = spec or {}
        if not spec.get("external") and key in users and users[key] <= set(services):
            owned.append(str(spec.get("name") or key))
    return sorted(owned)


def format_command(env: Mapping[str, str], argv: Sequence[str]) -> str:
    """The command as `set -x` would show it."""
    prefix = ["env", *(f"{k}={v}" for k, v in env.items())] if env else []
    return "+ " + shlex.join([*prefix, *argv])


class Controller:
    """Runs one nemesis-ctl action against a checkout, or a deployment directory made by `nemesis init`."""

    def __init__(
        self,
        project_dir: Path,
        *,
        environ: Mapping[str, str] | None = None,
        runner: Runner = subprocess_runner,
        dry_run: bool = False,
        echo: Callable[[str], None] | None = None,
        capturer: Capturer = subprocess_capturer,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        spawner: devwatch.Spawner | None = None,
    ):
        self.project_dir = project_dir
        self.env_file = project_dir / ".env"
        self.environ = dict(os.environ if environ is None else environ)
        self.runner = runner
        self.dry_run = dry_run
        self.echo = echo or (lambda message: print(message, flush=True))
        self.capturer = capturer
        self.clock = clock
        self.sleep = sleep
        self.spawner = spawner or devwatch.subprocess_spawner
        # nemesis.toml's settings: passed to compose, but left out of the commands shown (`nemesis config show`)
        self.settings_names: set[str] = set()
        # A deployment made by `nemesis init`: prod from prebuilt images only (there is no source to build)
        self.from_bundle = deploy.is_deployment_dir(project_dir) and not deploy.is_checkout(project_dir)

    # --- helpers ---

    def for_deployment_dir(self, d: Deployment, *, starting: bool = False) -> Deployment:
        """In a deployment made by `nemesis init`: refuse dev and --build, and warn when its files are from another
        release than this CLI (its nemesis.toml pins the images, deploy.image_tag)."""
        if not self.from_bundle:
            return d
        if d.environment != "prod":
            raise CtlError(
                f"{self.project_dir} is a deployment made by `nemesis init`, which runs prod from prebuilt images. "
                "The dev environment builds from source; run it from a Nemesis checkout."
            )
        if d.build:
            raise CtlError(
                "--build builds the images from source and needs a Nemesis checkout; a deployment made by "
                "`nemesis init` runs the prebuilt images."
            )
        try:
            files_version = deploy.read_marker(self.project_dir).get("version", "")
        except deploy.DeployError as e:
            raise CtlError(str(e)) from e
        if starting:
            if files_version != (running := cli_version()):
                self.echo(
                    f"Warning: this deployment's files are from version {files_version or 'unknown'} but this CLI is "
                    f"{running}; run `nemesis init --upgrade` to update them."
                )
            tag = self.environ.get(deploy.IMAGE_TAG_ENVVAR) or d.settings_env.get(deploy.IMAGE_TAG_ENVVAR, "")
            self.echo(f"Images: :{tag}")
        return d

    def _run(self, argv: Sequence[str], extra_env: Mapping[str, str] | None = None, *, show: bool = True) -> int:
        extra_env = dict(extra_env or {})
        if show:
            shown = {k: v for k, v in extra_env.items() if k not in self.settings_names}
            print(format_command(shown, argv), file=sys.stderr, flush=True)
        if self.dry_run:
            return 0
        return self.runner(argv, {**self.environ, **extra_env}, self.project_dir, False)

    def _check(self, argv: Sequence[str], extra_env: Mapping[str, str] | None = None) -> None:
        if (rc := self._run(argv, extra_env)) != 0:
            raise SystemExit(rc)

    def ensure_env_file(self) -> None:
        """The CLI's secrets live in .env: create it (env.example's secret placeholders only) if it doesn't exist."""
        if self.env_file.is_file():
            return
        example = self.project_dir / "env.example"
        if not example.is_file():
            raise CtlError(f"{example} not found: the deployment's files are incomplete (`nemesis init --upgrade`).")
        if self.dry_run:
            self.echo("(dry run: .env, for the generated secrets, is not created)")
            return
        envfile.create_secrets_env_file(self.env_file, example)

    def apply_settings(self, d: Deployment) -> None:
        """nemesis.toml's settings and [secrets] count like the environment's (a variable already set there wins);
        an optional secret set nowhere is empty. Warn when .env gives a setting another value: it isn't used."""
        if ignored := envfile.ignored_settings(self.env_file, d.settings_env):
            self.echo(
                "Note: .env sets " + ", ".join(ignored) + ", which the nemesis CLI takes from nemesis.toml instead "
                "(`nemesis config show` lists the values used)."
            )
        self.environ.update(d.settings_env)
        self.settings_names |= set(d.settings_env)
        for name, value in d.secrets.items():
            self.environ.setdefault(name, value)
        for name in registry.OPTIONAL_SECRETS:
            if name not in self.environ and not envfile.env_file_value(self.env_file, name):
                self.environ[name] = ""

    def check_nemesis_url(self) -> None:
        """Compose appends paths to NEMESIS_URL (GF_SERVER_ROOT_URL is ${NEMESIS_URL}grafana), so it must end in "/".
        nemesis.toml's access.url gets one added; a NEMESIS_URL set in the environment wins over it and is checked."""
        url = self.environ.get("NEMESIS_URL")
        if url is not None and not url.endswith("/"):
            raise CtlError(f"NEMESIS_URL must end in '/', got {url!r} (e.g. https://nemesis.example.com:7443/).")

    def check_litellm_config(self, d: Deployment) -> None:
        """With the llm profile, the LiteLLM config file (LITELLM_CONFIG_FILE, relative to the deployment directory)
        must exist: compose would otherwise mount an empty directory there. A local one is gitignored, so it is the
        file most likely to be missing."""
        if "llm" not in d.profiles:
            return
        name = self.environ.get("LITELLM_CONFIG_FILE") or envfile.env_file_value(self.env_file, "LITELLM_CONFIG_FILE")
        if name and not (self.project_dir / name).is_file():
            raise CtlError(
                f"LiteLLM's config file {name} (LITELLM_CONFIG_FILE, nemesis.toml's [llm] litellm_config) does not "
                "exist. To chain to another LiteLLM, copy infra/litellm/config.upstream.example.yml to it "
                "(docs/agents.md, Chaining to another LiteLLM)."
            )

    @property
    def compose_file(self) -> Path:
        return self.project_dir / "compose.yaml"

    def prepare_storage(self, d: Deployment) -> Deployment:
        """The object store: compose's storage settings, and whether the bundled SeaweedFS runs (start only); also
        whether PII detection's model, the OCR languages and folder-watcher services run."""
        try:
            backend, env = envfile.storage_environment(self.env_file, self.environ)
        except envfile.EnvFileError as e:
            raise CtlError(str(e)) from e
        self.environ.update(env)
        # Derived from nemesis.toml's settings (an empty storage allowlist: the endpoint's host), so they replace them
        settings = {name: env.get(name, value) for name, value in d.settings_env.items()}
        pii_detection = self.environ.get("ENABLE_PII_DETECTION") or envfile.env_file_value(
            self.env_file, "ENABLE_PII_DETECTION"
        )
        use_ocr = self.environ.get("TIKA_USE_OCR")
        if use_ocr is None:
            use_ocr = envfile.env_file_value(self.env_file, "TIKA_USE_OCR")
        ocr_languages = self.environ.get("TIKA_OCR_LANGUAGES") or envfile.env_file_value(
            self.env_file, "TIKA_OCR_LANGUAGES"
        )
        mounted = self.environ.get("ENABLE_MOUNTED_CONTAINERS") or envfile.env_file_value(
            self.env_file, "ENABLE_MOUNTED_CONTAINERS"
        )
        return replace(
            d,
            seaweedfs=backend == "seaweedfs",
            pii_model=(pii_detection or "").lower() == "true",
            ocr_languages=bool(use_ocr) and bool(set((ocr_languages or "").replace("+", " ").split()) - {"eng"}),
            mounted_containers=(mounted or "").lower() == "true",
            settings_env=settings,
        )

    def prepare_start_secrets(self) -> None:
        """Replace .env's <N_CHAR_RANDOM_STRING> placeholders with random secrets, check that every required setting
        is set, and export the values compose needs (start only)."""
        envfile.warn_renamed_names(self.env_file, self.environ)
        try:
            if self.dry_run:
                self.echo("(dry run: secrets in .env are not generated or added)")
            else:
                # A .env from an older release lacks the generated secrets added since (nemesis.toml's win)
                envfile.add_missing_generated_secrets(
                    self.env_file, self.project_dir / "env.example", self.settings_names
                )
                envfile.fill_random_placeholders(self.env_file)
            # Every setting compose needs must be in .env: there are no hidden defaults
            envfile.check_required_settings(self.env_file, self.compose_file, self.environ)
        except envfile.EnvFileError as e:
            raise CtlError(str(e)) from e
        if self.dry_run:
            return
        envfile.warn_if_env_file_shared(self.env_file)
        try:
            self.environ.update(envfile.url_encoded_credentials(self.env_file, URL_CREDENTIALS, self.environ))
        except envfile.EnvFileError as e:
            raise CtlError(str(e)) from e
        # A self-signed certificate per deployment (none ships with Nemesis); your own server.crt/server.key is kept
        try:
            certs = self.project_dir / "infra" / "traefik" / "certs"
            tlscert.ensure_tls_certificate(certs, self.env_file, self.environ, self.echo)
        except tlscert.CertError as e:
            raise CtlError(str(e)) from e
        self.environ["NEMESIS_TLS_CERT_SHA256"] = tlscert.certificate_fingerprint(certs)
        # The Dapr sidecars' CA and per-app tokens (Sentry signs each sidecar's mTLS certificate for its own app ID)
        try:
            pki = self.project_dir / "infra" / "dapr" / "pki"
            daprpki.ensure_dapr_pki(pki, self.echo)
        except daprpki.PkiError as e:
            raise CtlError(str(e)) from e
        self.environ["DAPR_TRUST_ANCHORS"] = daprpki.trust_anchors(pki)

    def prepare_down_secrets(self, d: Deployment) -> None:
        """stop/clean/status never generate or write secrets, but compose still interpolates the file, so supply
        throwaway values for the required settings that have none (nemesis.toml's settings count)."""
        self.environ.update(d.settings_env)
        self.settings_names |= set(d.settings_env)
        required = envfile.required_compose_settings(self.compose_file)
        self.environ.update(envfile.placeholders_for_compose_down(self.env_file, required, self.environ))

    def write_version_info(self) -> None:
        self.echo("Generating version information...")
        version = self.project_dir / "version.json"
        self._check([str(self.project_dir / "tools" / "generate-version.sh"), str(version), "local"])
        # Dev mounts this repo-root file; prod builds get it as the frontend's VERSION_JSON build arg
        # (compose.prod.build.yaml). Nothing is copied into projects/: the dev container would leave root-owned files.
        if version.is_file():
            self.environ["NEMESIS_VERSION_JSON"] = version.read_text()

    def _query(self, env: Mapping[str, str], argv: Sequence[str]) -> str:
        """The output of a read-only compose command (`config`), run in a dry run too. Required settings without a
        value (in a dry run, those start derives) get throwaway values: only the services and volumes are read."""
        query_env = {**self.environ, **env}
        required = envfile.required_compose_settings(self.compose_file)
        query_env.update(envfile.placeholders_for_compose_down(self.env_file, required, query_env))
        rc, out = self.capturer(argv, query_env, self.project_dir)
        if rc != 0:
            raise CtlError(f"`docker compose config` failed (exit {rc}): the services could not be listed.")
        return out

    def select_services(self, action: str, d: Deployment) -> Deployment:
        """The services named, checked against the compose config of this environment and profiles, with their
        companions (select_services)."""
        if not d.services:
            return d
        env, base = action_base_args(action, d)
        selected = select_services(d.services, self._query(env, [*base, "config", "--services"]).split())
        self.echo("Services: " + ", ".join(selected))
        return replace(d, services=tuple(selected))

    def owned_volumes(self, d: Deployment) -> list[str]:
        """The named volumes only d.services use, of every service with every profile enabled."""
        env, base = action_base_args("clean", d)
        out = self._query(env, [*base[:2], "--profile", "*", *base[2:], "config"])
        try:
            config = yaml.safe_load(out) or {}
        except yaml.YAMLError as e:
            raise CtlError(f"Could not parse `docker compose config` output: {e}") from e
        return owned_volumes(config, d.services)

    def _replicas_file(self) -> Path:
        return sizing.override_path(self.project_dir, self.environ)

    def size_enrichment(self, d: Deployment) -> Deployment:
        """Decide the file-enrichment replica count and write (or remove) the compose override for it."""
        if d.environment != "prod":
            # Dev runs one instance: passing any -f would also stop compose loading compose.override.yaml
            if d.enrichment_replicas not in (None, 1):
                raise CtlError("File-enrichment replicas are only supported in the prod environment.")
            return d
        try:
            if d.enrichment_replicas is None:
                cpus = sizing.detect_cpus(self.environ)
                replicas, reason = sizing.auto_replicas(cpus), f"sized for {cpus} CPUs"
            else:
                replicas, reason = d.enrichment_replicas, "as configured"
        except sizing.SizingError as e:
            raise CtlError(str(e)) from e
        noun = "replica" if replicas == 1 else "replicas, each with its own Dapr sidecar"
        self.echo(f"File enrichment: {replicas} {noun} ({reason})")

        path = self._replicas_file()
        if self.dry_run:
            if replicas > 1:
                self.echo(f"(dry run: {path} is not written)")
        elif replicas > 1:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(sizing.render_override(self.project_dir, replicas, build=d.builds))
        else:
            # `up --remove-orphans` removes the replicas the last start ran
            path.unlink(missing_ok=True)
        return replace(d, replicas_file=path if replicas > 1 else None)

    def with_existing_replicas(self, d: Deployment) -> Deployment:
        """Include the replicas the last start created, so stop/clean/status/logs cover them too."""
        path = self._replicas_file()
        if d.environment == "prod" and path.is_file():
            return replace(d, replicas_file=path)
        return d

    def _forget_replicas(self, d: Deployment) -> None:
        # Not after stopping some services: the replicas the override adds may still run
        if d.replicas_file is not None and not d.services and not self.dry_run:
            d.replicas_file.unlink(missing_ok=True)

    # --- actions ---

    def start(self, d: Deployment) -> None:
        d = self.for_deployment_dir(d, starting=True)
        self.ensure_env_file()
        self.apply_settings(d)
        self.check_nemesis_url()
        self.check_litellm_config(d)
        self.prepare_start_secrets()
        d = self.prepare_storage(d)
        self.echo(f"--- Preparing to Start Services for '{d.environment}' environment ---")
        d = self.size_enrichment(d)
        d = self.select_services("start", d)
        if not self.from_bundle:  # the prebuilt images carry their own version information
            self.write_version_info()
        if d.builds:
            # The python base images (compose.base.yaml) build as part of this: the build files include them
            self.echo("Building and starting services...")
        else:
            self.echo("Starting services...")
        self._execute("start", d)
        if d.environment == "dev":
            self.start_dev_watch(d)
        if d.wait:
            self.wait_until_ready(d)
            self._done("\nAll services are up and healthy.")
        else:
            self._done("\nServices are up and running.")

    def stop(self, d: Deployment) -> None:
        d = self.for_deployment_dir(d)
        self.prepare_down_secrets(d)
        self.echo(f"--- Preparing to Stop Services for '{d.environment}' environment ---")
        d = self.select_services("stop", self.with_existing_replicas(d))
        self._execute("stop", d)
        self._forget_replicas(d)
        self._done("\nServices and containers have been stopped and removed.")

    def clean(self, d: Deployment) -> None:
        d = self.for_deployment_dir(d)
        self.prepare_down_secrets(d)
        self.echo(f"--- Preparing to Clean Services and Volumes for '{d.environment}' environment ---")
        d = self.select_services("clean", self.with_existing_replicas(d))
        volumes = self.owned_volumes(d) if d.services else []
        self._execute("clean", d)
        if volumes:
            # --force: one never created is no error; one a container still uses is
            self._check(["docker", "volume", "rm", "--force", *volumes])
        elif d.services:
            self.echo("No named volume belongs to these services alone; none removed.")
        self._forget_replicas(d)
        self._done("\nServices, containers, and volumes have been stopped and removed.")

    def _done(self, message: str) -> None:
        self.echo("\n(dry run: nothing was run)" if self.dry_run else message)

    def _execute(self, action: str, d: Deployment) -> None:
        env, argv = compose_command(action, d)
        # Every start, and every stop and clean of all services, ends the watcher an earlier dev start left
        if not self.dry_run and (action == "start" or not d.services):
            devwatch.stop(self.project_dir, self.environ)
        self.echo("\nRunning command:")
        self._check(argv, env)

    def start_dev_watch(self, d: Deployment) -> None:
        """`docker compose watch` in the background: compose.override.yaml's develop.watch rules rebuild a service when
        its dependencies or Dockerfile change."""
        env, base = compose_base_args(d, for_build=False)
        argv = [*base, "watch", "--no-up"]
        if self.dry_run:
            print(format_command(env, argv) + " &", file=sys.stderr, flush=True)
            return
        log = devwatch.start(argv, {**self.environ, **env}, self.project_dir, self.spawner)
        self.echo(f"Watching for dependency changes in the background (log: {log}); stop or clean ends it.")

    def wait_until_ready(self, d: Deployment) -> None:
        """Poll `docker compose ps` until every container is ready; raise CtlError on a failure or timeout."""
        env, base = compose_base_args(d, for_build=False)
        argv = [*base, "ps", "--all", "--format", "json"]
        self.echo(f"\nWaiting up to {d.wait_timeout}s for services to become healthy...")
        if self.dry_run:
            print(format_command(env, argv), file=sys.stderr, flush=True)
            return
        # `ps --all` also lists the project's containers from profiles this deployment doesn't enable (left by an
        # earlier start with --monitoring, say); only the services it includes count
        rc, out = self.capturer([*base, "config", "--services"], {**self.environ, **env}, self.project_dir)
        if rc != 0:
            raise CtlError(f"`docker compose config` failed (exit {rc}) while waiting for services.")
        services = set(out.split())
        if d.services:  # only the services this start named
            services &= set(d.services)
        deadline = self.clock() + d.wait_timeout
        last = None
        while True:
            rc, out = self.capturer(argv, {**self.environ, **env}, self.project_dir)
            if rc != 0:
                raise CtlError(f"`docker compose ps` failed (exit {rc}) while waiting for services.")
            try:
                containers = [c for c in health.parse_ps(out) if c.service in services]
            except (ValueError, TypeError) as e:
                raise CtlError(f"Could not parse `docker compose ps` output: {e}") from e
            readiness = health.classify(containers)
            if readiness.failed:
                failed = ", ".join(f"{name} ({why})" for name, why in readiness.failed.items())
                raise CtlError(
                    f"Service(s) failed to start: {failed}\n"
                    f"Check their logs with: nemesis logs -e {d.environment} <service>"
                )
            if readiness.total and readiness.done:
                self.echo(health.summarize(readiness))
                return
            line = health.summarize(readiness) if readiness.total else "no containers yet"
            if line != last:
                self.echo(line)
                last = line
            if self.clock() >= deadline:
                raise CtlError(
                    f"Timed out after {d.wait_timeout}s; {line}\n"
                    "The services keep starting in the background; check them with `nemesis status` "
                    "and `nemesis logs`."
                )
            self.sleep(WAIT_POLL_INTERVAL)

    def compose(self, d: Deployment, args: Sequence[str]) -> int:
        """Run any other compose subcommand (ps, logs, ...) with the deployment's profiles and files."""
        d = self.for_deployment_dir(d)
        self.prepare_down_secrets(d)
        env, argv = compose_base_args(self.with_existing_replicas(d), for_build=False)
        return self._run([*argv, *args], env)


def ordered_profiles(profiles: frozenset[str]) -> list[str]:
    return [p for p in PROFILES if p in profiles]
