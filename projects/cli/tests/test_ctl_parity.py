"""`nemesis start/stop/clean` and tools/nemesis-ctl.sh must make the same docker calls and leave the same .env.

Both run against a scratch copy of the repo's tools/ with a stub `docker` on PATH that records each call
and the value compose would interpolate for each variable (the environment's, else .env's). The script reads its
settings from .env, the CLI from nemesis.toml (its defaults are env.example's values): a test that changes a setting
gives the script a .env line and the CLI the same value in nemesis.toml.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from nemesis_cli.main import cli

REPO = Path(__file__).resolve().parents[3]

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or not (REPO / "tools" / "nemesis-ctl.sh").is_file(),
    reason="bash or tools/nemesis-ctl.sh unavailable",
)

RECORDED_VARS = [
    "NEMESIS_MONITORING",
    "NEMESIS_LLM",
    "PHOENIX_ENABLED",
    "HASURA_ADMIN_SECRET",
    "LITELLM_SALT_KEY",
    "LITELLM_ADMIN_PASSWORD",
    "POSTGRES_USER_URLENC",
    "POSTGRES_PASSWORD_URLENC",
    "RABBITMQ_USER_URLENC",
    "RABBITMQ_PASSWORD_URLENC",
    "NEMESIS_PASSWORD",
    "NEMESIS_TLS_CERT_SHA256",
    "POSTGRES_PASSWORD",
    "RABBITMQ_PASSWORD",
    "S3_SECRET_KEY",
    "DAPR_API_TOKEN",
    "EGRESS_PROXY_LLM_PASSWORD",
    "EGRESS_PROXY_ALERTING_PASSWORD",
    "EGRESS_PROXY_TITUS_PASSWORD",
    "EGRESS_PROXY_LLM_PASSWORD_URLENC",
    "EGRESS_PROXY_TITUS_PASSWORD_URLENC",
    "S3_PROXY_URL",
    "EGRESS_PROXY_STORAGE_ALLOW",
    "EGRESS_PROXY_STORAGE_PORTS",
    # Settings: the CLI passes nemesis.toml's (its defaults here), the script leaves .env's to compose
    "LOG_LEVEL",
    "NEMESIS_IMAGE_TAG",
    "NEMESIS_USER",
    "SYMBOL_STORES",
    "EGRESS_PROXY_SYMBOLS_ALLOW",
    "EGRESS_PROXY_ALLOWED_PORTS",
    "TIKA_USE_OCR",
    "PII_DETECTION_THRESHOLD",
    "DISABLED_RULES",
    "AWS_ACCESS_KEY_ID",
    "STORAGE_BACKEND",
]

STUB_DOCKER = (
    """#!/bin/bash
if [ "$1" = volume ] && [ "$2" = inspect ]; then
  [ "${STUB_VOLUME_EXISTS:-false}" = true ] && exit 0 || exit 1
fi
# The value compose sees: the environment's, else .env's (unquoted), else <unset>
value() {
  if [ -n "${!1+x}" ]; then printf '%s' "${!1}"; return; fi
  local line
  line=$(grep -E "^$1=" .env 2>/dev/null | tail -n 1)
  [ -n "$line" ] || { printf '<unset>'; return; }
  line=${line#*=}
  # (no ${line:1:-1}: macOS's bash 3.2 has no negative length)
  case "$line" in \\"*\\" | \\'*\\') line=${line#?}; line=${line%?} ;; esac
  printf '%s' "$line"
}
{
  printf 'docker'; printf ' %q' "$@"; printf '\\n'
"""
    + "".join(f'  printf "  {v}=%q\\n" "$(value {v})"\n' for v in RECORDED_VARS)
    + """} >> "$STUB_LOG"
# `compose ... config --services` and `compose ... config`: the services and config the tests give
if [ "$1" = compose ] && [ "${*: -1}" = --services ]; then
  printf '%s\\n' ${STUB_SERVICES:-}
elif [ "$1" = compose ] && [ "${*: -1}" = config ] && [ -n "${STUB_CONFIG:-}" ]; then
  cat "$STUB_CONFIG"
fi
exit "${STUB_EXIT:-0}"
"""
)


def env_template(litellm_password: str = "") -> str:
    """env.example with a few secrets already set (one with characters URLs need encoded); the others keep their
    <N_CHAR_RANDOM_STRING> placeholders, and so does LITELLM_ADMIN_PASSWORD unless one is given."""
    text = (REPO / "env.example").read_text()
    for name, value in (("RABBITMQ_PASSWORD", "Qw@rty 123"), ("POSTGRES_PASSWORD", "pg-pass-1")):
        text = re.sub(rf"^{name}=.*$", f'{name}="{value}"', text, count=1, flags=re.M)
    if litellm_password:
        text = re.sub(r"^LITELLM_ADMIN_PASSWORD=.*$", f'LITELLM_ADMIN_PASSWORD="{litellm_password}"', text, flags=re.M)
    return text


def make_checkout(root: Path, env_content: str | None) -> Path:
    (root / "tools" / "lib").mkdir(parents=True)
    shutil.copy(REPO / "tools" / "nemesis-ctl.sh", root / "tools")
    shutil.copy(REPO / "tools" / "lib" / "env_secrets.sh", root / "tools" / "lib")
    shutil.copy(REPO / "tools" / "lib" / "tls_cert.sh", root / "tools" / "lib")
    shutil.copy(REPO / "tools" / "lib" / "dapr_pki.sh", root / "tools" / "lib")
    # The start scripts check .env against the settings compose.yaml requires
    shutil.copy(REPO / "compose.yaml", root)
    shutil.copy(REPO / "env.example", root)
    # A start with --llm checks that LiteLLM's config file (LITELLM_CONFIG_FILE) is there
    (root / "infra" / "litellm").mkdir(parents=True)
    shutil.copy(REPO / "infra" / "litellm" / "config.yml", root / "infra" / "litellm")
    gen = root / "tools" / "generate-version.sh"
    gen.write_text('#!/bin/bash\necho "{}" > "$1"\n')
    (root / "compose.base.yaml").write_text("")
    (root / "projects" / "frontend" / "public").mkdir(parents=True)
    if env_content is not None:
        (root / ".env").write_text(env_content)
        (root / ".env").chmod(0o600)
    for script in (gen, root / "tools" / "nemesis-ctl.sh"):
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return root


@pytest.fixture
def stub_path(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(STUB_DOCKER)
    docker.chmod(0o755)
    return bin_dir


def mask_secrets(text: str) -> str:
    """Random secrets differ between runs; keep their shape."""
    text = re.sub(r"(?<![A-Za-z0-9])[A-Za-z0-9]{32}(?![A-Za-z0-9])", "<random32>", text)
    # Each checkout gets its own certificate
    return re.sub(r"(?:[0-9A-F]{2}\\?:){31}[0-9A-F]{2}", "<cert-sha256>", text)


# The recorded variables that are settings (the CLI passes nemesis.toml's; the script supplies placeholders for
# stop/clean when .env lacks them)
SETTING_VARS = {
    "LOG_LEVEL", "NEMESIS_IMAGE_TAG", "NEMESIS_USER", "SYMBOL_STORES", "EGRESS_PROXY_SYMBOLS_ALLOW",
    "EGRESS_PROXY_ALLOWED_PORTS", "TIKA_USE_OCR", "PII_DETECTION_THRESHOLD",
    "DISABLED_RULES", "AWS_ACCESS_KEY_ID", "STORAGE_BACKEND", "PHOENIX_ENABLED", "EGRESS_PROXY_STORAGE_ALLOW",
    "EGRESS_PROXY_STORAGE_PORTS",
}  # fmt: skip


def without_settings(calls: str) -> str:
    return "\n".join(line for line in calls.splitlines() if line.strip().split("=", 1)[0] not in SETTING_VARS)


def synchronous_spawner(argv, env, cwd, log):
    """The CLI's dev watcher, run to completion against the stub docker (the script's runs in the background)."""
    with log.open("wb") as out:
        subprocess.run(list(argv), env=dict(env), cwd=cwd, stdout=out, stderr=subprocess.STDOUT, check=False)
    return 2**22 + 1


def wait_for_watcher(log: Path) -> None:
    """The script starts the dev watcher in the background: wait until the stub has recorded its call, to the last
    variable (the stub writes a call line by line)."""
    last_var = re.compile(rf"^  {RECORDED_VARS[-1]}=.*\n", re.M)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        _, found, rest = log.read_text().partition(" watch --no-up")
        if found and last_var.search(rest):
            return
        time.sleep(0.05)


@pytest.fixture(autouse=True)
def cli_watcher_runs_the_stub(monkeypatch):
    from nemesis_cli.ctl import devwatch

    monkeypatch.setattr(devwatch, "subprocess_spawner", synchronous_spawner)


def run_both(tmp_path, stub_path, args, *, env_content, extra_env=None, toml=None, output=False):
    """Run the script and the CLI; `toml` is the CLI checkout's nemesis.toml (the same settings as env_content).
    With `output`, each result also has what the command printed."""
    results = {}
    for impl in ("bash", "python"):
        checkout = make_checkout(tmp_path / impl, env_content)
        if impl == "python" and toml is not None:
            (checkout / "nemesis.toml").write_text(toml)
        log = tmp_path / f"{impl}.log"
        log.touch()
        env = {
            "PATH": f"{stub_path}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "XDG_CONFIG_HOME": str(tmp_path / "xdg"),
            "STUB_LOG": str(log),
            # Replicas are a CLI-only feature (sized to the CPUs); with one, the CLI must match the script exactly
            "NEMESIS_ENRICHMENT_REPLICAS": "1",
            "XDG_STATE_HOME": str(tmp_path / "state"),
            **(extra_env or {}),
        }
        if impl == "bash":
            proc = subprocess.run(
                [str(checkout / "tools" / "nemesis-ctl.sh"), *args],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            rc = proc.returncode
            printed = proc.stdout + proc.stderr
            if rc == 0 and args[:2] == ["start", "dev"]:
                wait_for_watcher(log)
        else:
            saved = os.environ.copy()
            os.environ.clear()
            os.environ.update(env)
            try:
                result = CliRunner().invoke(cli, [*args, "--project-dir", str(checkout)])
            finally:
                os.environ.clear()
                os.environ.update(saved)
            rc = result.exit_code
            printed = result.output
        env_file = checkout / ".env"
        results[impl] = {
            "rc": rc,
            "calls": mask_secrets(log.read_text()),
            "env": mask_secrets(env_file.read_text()) if env_file.exists() else None,
            "version": (checkout / "version.json").exists(),
        }
        if output:
            results[impl]["output"] = printed
    return results["bash"], results["python"]


@pytest.mark.parametrize(
    "args",
    [
        ["start", "prod"],
        ["start", "prod", "--build"],
        ["start", "dev"],
        ["start", "prod", "--monitoring", "--llm"],
        ["start", "dev", "--llm"],
        ["start", "dev", "--seed"],
        ["stop", "prod"],
        ["stop", "prod", "--monitoring", "--llm"],
        ["clean", "dev", "--monitoring"],
        ["clean", "prod", "--llm"],
    ],
    ids=" ".join,
)
def test_same_docker_calls_and_env(tmp_path, stub_path, args):
    bash, py = run_both(tmp_path, stub_path, args, env_content=env_template("oldpw"))
    assert bash["rc"] == 0
    assert py == bash
    assert bash["calls"]  # the stub was actually reached


def test_same_result_with_phoenix_env(tmp_path, stub_path):
    env = env_template("")
    bash, py = run_both(
        tmp_path, stub_path, ["start", "prod", "--llm"], env_content=env, extra_env={"PHOENIX_ENABLED": "false"}
    )
    assert py == bash
    assert "PHOENIX_ENABLED=false" in bash["calls"]


def test_both_generate_the_admin_password_and_supply_a_placeholder_on_stop(tmp_path, stub_path):
    env = env_template("x")
    bash, py = run_both(tmp_path, stub_path, ["start", "prod"], env_content=env)
    assert py == bash
    assert 'NEMESIS_PASSWORD="<random32>"' in bash["env"]
    bash, py = run_both(tmp_path / "stop", stub_path, ["stop", "prod"], env_content="")
    assert without_settings(py["calls"]) == without_settings(bash["calls"])
    assert "NEMESIS_PASSWORD=unused-by-compose-down" in bash["calls"]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_both_create_the_same_certificate(tmp_path, stub_path):
    env = re.sub(r"^NEMESIS_URL=.*$", 'NEMESIS_URL="https://nemesis.corp.local:7443/"', env_template("x"), flags=re.M)
    toml = '[access]\nurl = "https://nemesis.corp.local:7443/"\n'
    bash, py = run_both(tmp_path, stub_path, ["start", "prod"], env_content=env, toml=toml)
    assert py == bash and bash["rc"] == 0
    described = []
    for impl in ("bash", "python"):
        crt = tmp_path / impl / "infra" / "traefik" / "certs" / "server.crt"
        described.append(
            subprocess.run(
                ["openssl", "x509", "-in", str(crt), "-noout", "-subject", "-ext", "subjectAltName"],
                capture_output=True, text=True, check=True,
            ).stdout
        )  # fmt: skip
        assert (crt.parent / "server.key").stat().st_mode & 0o777 == 0o600
    assert described[0] == described[1]
    # OpenSSL versions differ in spacing ("CN = host" vs "CN=host")
    assert re.search(r"CN ?= ?nemesis\.corp\.local", described[0]) and "DNS:nemesis.corp.local" in described[0]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_both_create_the_same_dapr_pki(tmp_path, stub_path):
    bash, py = run_both(tmp_path, stub_path, ["start", "prod"], env_content=env_template("x"))
    assert py == bash and bash["rc"] == 0
    made = {}
    for impl in ("bash", "python"):
        pki = tmp_path / impl / "infra" / "dapr" / "pki"
        assert pki.stat().st_mode & 0o777 == 0o700
        made[impl] = {path.name: daprpki_identity(path) for path in sorted(pki.iterdir())}
        assert all(path.stat().st_mode & 0o777 == 0o644 for path in pki.iterdir())
    assert made["bash"] == made["python"]
    assert made["bash"]["web-api.token"] == "spiffe://public/ns/default/web-api"
    assert made["bash"]["issuer.crt"] == "O=spiffe://localhost/ns/default/dapr-sentry"


def daprpki_identity(path: Path) -> str:
    """What a PKI file is for: a certificate's subject, a token's subject (its signature checked against the JWKS
    next to it), or the file's kind."""

    def b64(part: str) -> bytes:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))

    if path.suffix == ".crt":
        return x509.load_pem_x509_certificate(path.read_bytes()).subject.rfc4514_string()
    if path.suffix == ".token":
        key = json.loads((path.parent / "jwks.json").read_text())["keys"][0]
        public = rsa.RSAPublicNumbers(int.from_bytes(b64(key["e"])), int.from_bytes(b64(key["n"]))).public_key()
        header, claims, signature = path.read_text().strip().split(".")
        public.verify(b64(signature), f"{header}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
        assert json.loads(b64(claims))["aud"] == "spiffe://localhost/ns/default/dapr-sentry"
        return json.loads(b64(claims))["sub"]
    return path.suffix


def test_both_refuse_invalid_phoenix(tmp_path, stub_path):
    bash, py = run_both(
        tmp_path,
        stub_path,
        ["start", "prod", "--llm"],
        env_content=env_template(""),
        extra_env={"PHOENIX_ENABLED": "yes"},
    )
    assert bash["rc"] != 0 and py["rc"] != 0
    assert bash["calls"] == py["calls"] == ""


def test_without_env_file_the_script_refuses_and_the_cli_creates_one(tmp_path, stub_path):
    """The script needs a .env copied from env.example; the CLI keeps only its generated secrets there."""
    bash, py = run_both(tmp_path, stub_path, ["start", "prod"], env_content=None)
    assert bash["rc"] != 0 and bash["calls"] == ""
    assert py["rc"] == 0, py
    assert 'HASURA_ADMIN_SECRET="<random32>"' in py["env"] and "LOG_LEVEL" not in py["env"]
    assert "LOG_LEVEL=INFO" in py["calls"]


def test_both_stop_without_env_file(tmp_path, stub_path):
    bash, py = run_both(tmp_path, stub_path, ["stop", "prod"], env_content=None)
    assert bash["rc"] == py["rc"] == 0
    assert without_settings(py["calls"]) == without_settings(bash["calls"])
    assert "HASURA_ADMIN_SECRET=unused-by-compose-down" in py["calls"]
    assert "LOG_LEVEL=INFO" in py["calls"]  # nemesis.toml's default


def test_both_refuse_dollar_in_credentials(tmp_path, stub_path):
    env = env_template("").replace("pg-pass-1", "pg$pass")
    bash, py = run_both(tmp_path, stub_path, ["start", "prod"], env_content=env)
    assert bash["rc"] != 0 and py["rc"] != 0
    assert bash["calls"] == py["calls"] == ""


def test_both_propagate_docker_failure(tmp_path, stub_path):
    bash, py = run_both(tmp_path, stub_path, ["stop", "prod"], env_content="", extra_env={"STUB_EXIT": "3"})
    assert bash["rc"] == py["rc"] == 3


GENERATED_CREDENTIALS = [
    "POSTGRES_PASSWORD",
    "RABBITMQ_PASSWORD",
    "S3_SECRET_KEY",
    "DAPR_API_TOKEN",
    "EGRESS_PROXY_LLM_PASSWORD",
    "EGRESS_PROXY_ALERTING_PASSWORD",
    "EGRESS_PROXY_TITUS_PASSWORD",
]


def test_both_generate_every_credential_for_a_fresh_env_example(tmp_path, stub_path):
    """A .env copied from env.example has placeholders for its secrets: both fill the same ones, and compose gets
    them."""
    env = (REPO / "env.example").read_text()
    bash, py = run_both(tmp_path, stub_path, ["start", "prod", "--llm"], env_content=env)
    assert bash["rc"] == 0 and py == bash
    for name in GENERATED_CREDENTIALS + ["HASURA_ADMIN_SECRET", "NEMESIS_PASSWORD"]:
        assert f'{name}="<random32>"' in bash["env"], name
    assert 'LITELLM_SALT_KEY="<random32>"' in bash["env"]  # no sk-: only the master key takes it
    assert "RANDOM_STRING" not in re.sub(r"(?m)^#.*$", "", bash["env"])
    # The URL-encoded copies come from the generated values
    assert "POSTGRES_PASSWORD_URLENC=<random32>" in bash["calls"]
    assert "RABBITMQ_PASSWORD_URLENC=<random32>" in bash["calls"]
    assert "EGRESS_PROXY_LLM_PASSWORD_URLENC=<random32>" in bash["calls"]


def test_both_keep_a_set_credential(tmp_path, stub_path):
    env = re.sub(r"^S3_SECRET_KEY=.*$", 'S3_SECRET_KEY="my-s3-key"', env_template("x"), flags=re.M)
    bash, py = run_both(tmp_path, stub_path, ["start", "prod"], env_content=env)
    assert bash["rc"] == 0 and py == bash
    assert 'POSTGRES_PASSWORD="pg-pass-1"' in bash["env"]
    assert 'S3_SECRET_KEY="my-s3-key"' in bash["env"]
    assert 'RABBITMQ_PASSWORD="Qw@rty 123"' in bash["env"]
    for impl in ("bash", "python"):
        assert (tmp_path / impl / ".env").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "name", ["LOG_LEVEL", "NEMESIS_USER", "PROJECT_ALERT_PROVIDERS", "POSTGRES_HOST", "TIKA_USE_OCR"]
)
def test_a_setting_missing_from_dotenv_stops_the_script_not_the_cli(tmp_path, stub_path, name):
    """No hidden defaults: a setting env.example lists but .env lacks stops the script before any docker call; the
    CLI takes every setting from nemesis.toml (whose defaults list them all), not .env."""
    env = re.sub(rf"(?m)^{name}=.*\n", "", env_template("x"))
    bash, py = run_both(tmp_path, stub_path, ["start", "prod"], env_content=env)
    assert bash["rc"] != 0 and bash["calls"] == ""
    assert py["rc"] == 0 and py["calls"]


def test_both_supply_placeholders_for_every_credential_on_stop(tmp_path, stub_path):
    bash, py = run_both(tmp_path, stub_path, ["stop", "prod"], env_content="")
    assert bash["rc"] == py["rc"] == 0
    assert without_settings(py["calls"]) == without_settings(bash["calls"])
    for name in GENERATED_CREDENTIALS:
        assert f"{name}=unused-by-compose-down" in bash["calls"], name
    bash, py = run_both(tmp_path / "set", stub_path, ["stop", "prod"], env_content='DAPR_API_TOKEN="t"\n')
    assert without_settings(py["calls"]) == without_settings(bash["calls"])
    # A value in .env is left to compose (no placeholder for it)
    assert "DAPR_API_TOKEN=t" in bash["calls"]


def external_store(endpoint: str) -> str:
    env = re.sub(r"^STORAGE_BACKEND=.*$", 'STORAGE_BACKEND="s3"', env_template("x"), flags=re.M)
    return re.sub(r"^S3_ENDPOINT=.*$", f'S3_ENDPOINT="{endpoint}"', env, flags=re.M)


def external_store_toml(endpoint: str) -> str:
    return f'[storage]\nbackend = "s3"\nendpoint = "{endpoint}"\n'


def test_both_run_the_bundled_store_by_default(tmp_path, stub_path):
    bash, py = run_both(tmp_path, stub_path, ["start", "prod"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash
    assert "--profile seaweedfs" in bash["calls"]
    assert "S3_PROXY_URL=''" in bash["calls"] and "EGRESS_PROXY_STORAGE_ALLOW=''" in bash["calls"]


def test_both_reach_an_external_store_through_the_proxy(tmp_path, stub_path):
    bash, py = run_both(
        tmp_path,
        stub_path,
        ["start", "prod"],
        env_content=external_store("http://10.0.0.5:9000"),
        toml=external_store_toml("http://10.0.0.5:9000"),
    )
    assert bash["rc"] == 0 and py == bash
    assert "--profile seaweedfs" not in bash["calls"]
    assert "S3_PROXY_URL=http://storage:<random32>@egress-proxy:3129" in bash["calls"]
    assert "EGRESS_PROXY_STORAGE_ALLOW=10.0.0.5" in bash["calls"]
    assert "EGRESS_PROXY_STORAGE_PORTS=9000" in bash["calls"]
    # stop and clean always take the bundled store's containers down
    bash, py = run_both(
        tmp_path / "stop",
        stub_path,
        ["stop", "prod"],
        env_content=external_store("http://10.0.0.5:9000"),
        toml=external_store_toml("http://10.0.0.5:9000"),
    )
    assert bash["rc"] == 0 and py == bash and "--profile seaweedfs" in bash["calls"]


@pytest.mark.parametrize("endpoint", ["http://seaweedfs:8333", "s3.amazonaws.com"])
def test_both_refuse_a_misconfigured_external_store(tmp_path, stub_path, endpoint):
    bash, py = run_both(
        tmp_path, stub_path, ["start", "prod"], env_content=external_store(endpoint), toml=external_store_toml(endpoint)
    )
    assert bash["rc"] != 0 and py["rc"] != 0
    assert bash["calls"] == py["calls"] == ""


@pytest.mark.parametrize("action", ["stop", "clean"])
def test_both_stop_with_every_profile_and_an_old_env(tmp_path, stub_path, action):
    """A .env without the required settings (e.g. one from before they were required) can still be torn down."""
    bash, py = run_both(
        tmp_path, stub_path, [action, "prod", "--monitoring", "--llm"], env_content='DAPR_API_TOKEN="t"\n'
    )
    assert bash["rc"] == py["rc"] == 0, bash
    assert "--profile seaweedfs" in bash["calls"]


def test_a_nemesis_url_without_trailing_slash_stops_the_script_not_the_cli(tmp_path, stub_path):
    """Compose builds GF_SERVER_ROOT_URL as ${NEMESIS_URL}grafana. The CLI adds the missing "/" to nemesis.toml's
    access.url; the script, which passes .env through, stops with an error before any docker call."""
    env = re.sub(r"(?m)^NEMESIS_URL=.*$", 'NEMESIS_URL="https://nemesis.example.com:7443"', env_template("x"))
    bash, py = run_both(
        tmp_path,
        stub_path,
        ["start", "prod"],
        env_content=env,
        toml='[access]\nurl = "https://nemesis.example.com:7443"\n',
    )
    assert bash["rc"] != 0 and bash["calls"] == ""
    assert py["rc"] == 0 and py["calls"]


def test_both_refuse_a_nemesis_url_without_trailing_slash_from_the_environment(tmp_path, stub_path):
    bash, py = run_both(
        tmp_path,
        stub_path,
        ["start", "prod"],
        env_content=env_template("x"),
        extra_env={"NEMESIS_URL": "https://nemesis.example.com:7443"},
    )
    assert bash["rc"] != 0 and py["rc"] != 0
    assert bash["calls"] == py["calls"] == ""


def test_the_script_error_names_the_setting(tmp_path, stub_path):
    checkout = make_checkout(
        tmp_path / "bash",
        re.sub(r"(?m)^NEMESIS_URL=.*$", 'NEMESIS_URL="https://h:7443"', env_template("x")),
    )
    proc = subprocess.run(
        [str(checkout / "tools" / "nemesis-ctl.sh"), "start", "prod"],
        env={"PATH": f"{stub_path}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_LOG": str(tmp_path / "log")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "NEMESIS_URL must end in '/', got 'https://h:7443'" in proc.stderr


@pytest.mark.parametrize(
    ("action", "tail"), [("stop", "down --remove-orphans"), ("clean", "down --volumes --remove-orphans")]
)
def test_both_remove_orphans_on_down(tmp_path, stub_path, action, tail):
    """Replicas `nemesis start` added through its own compose override go with every stop and clean."""
    bash, py = run_both(tmp_path, stub_path, [action, "prod"], env_content=env_template("x"))
    assert bash["rc"] == py["rc"] == 0
    for result in (bash, py):
        assert tail in result["calls"]


def test_both_run_the_pii_model_service_only_with_pii_detection(tmp_path, stub_path):
    # env.example leaves PII detection off: no pii profile on start
    bash, py = run_both(tmp_path / "off", stub_path, ["start", "prod"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash and "--profile pii" not in bash["calls"]
    on = re.sub(r"^ENABLE_PII_DETECTION=.*$", "ENABLE_PII_DETECTION=true", env_template("x"), flags=re.M)
    bash, py = run_both(
        tmp_path / "on",
        stub_path,
        ["start", "prod"],
        env_content=on,
        toml="[processing]\nenable_pii_detection = true\n",
    )
    assert bash["rc"] == 0 and py == bash and "--profile pii" in bash["calls"]
    # stop and clean always take its container down
    bash, py = run_both(tmp_path / "stop", stub_path, ["stop", "prod"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash and "--profile pii" in bash["calls"]


def test_both_run_the_ocr_languages_service_only_for_ocr_beyond_english(tmp_path, stub_path):
    # env.example leaves OCR off: no ocr profile on start
    bash, py = run_both(tmp_path / "off", stub_path, ["start", "prod"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash and "--profile ocr" not in bash["calls"]

    def ocr(languages: str) -> str:
        env = re.sub(r"^TIKA_USE_OCR=.*$", 'TIKA_USE_OCR="true"', env_template("x"), flags=re.M)
        return re.sub(r"^TIKA_OCR_LANGUAGES=.*$", f'TIKA_OCR_LANGUAGES="{languages}"', env, flags=re.M)

    # English only is built in
    bash, py = run_both(
        tmp_path / "eng", stub_path, ["start", "prod"], env_content=ocr("eng"), toml="[processing]\nocr = true\n"
    )
    assert bash["rc"] == 0 and py == bash and "--profile ocr" not in bash["calls"]
    bash, py = run_both(
        tmp_path / "deu",
        stub_path,
        ["start", "prod"],
        env_content=ocr("eng deu"),
        toml='[processing]\nocr = true\nocr_languages = "eng deu"\n',
    )
    assert bash["rc"] == 0 and py == bash and "--profile ocr" in bash["calls"]
    # stop and clean always take its container down
    bash, py = run_both(tmp_path / "stop", stub_path, ["stop", "prod"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash and "--profile ocr" in bash["calls"]


def test_both_run_the_folder_watcher_only_with_mounted_containers(tmp_path, stub_path):
    # env.example leaves the mounted folder off: no folder-watcher
    bash, py = run_both(tmp_path / "off", stub_path, ["start", "prod"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash and "--profile mounted-containers" not in bash["calls"]
    env = re.sub(r"^ENABLE_MOUNTED_CONTAINERS=.*$", 'ENABLE_MOUNTED_CONTAINERS="true"', env_template("x"), flags=re.M)
    bash, py = run_both(
        tmp_path / "on",
        stub_path,
        ["start", "prod"],
        env_content=env,
        toml="[processing]\nmounted_containers = true\n",
    )
    assert bash["rc"] == 0 and py == bash and "--profile mounted-containers" in bash["calls"]
    # stop and clean always take its container down
    bash, py = run_both(tmp_path / "stop", stub_path, ["stop", "prod"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash and "--profile mounted-containers" in bash["calls"]


def test_both_watch_for_dependency_changes_after_a_dev_start_only(tmp_path, stub_path):
    """Dev: `docker compose watch --no-up` with the start's profiles, after `up`; its pid where both tools look."""
    bash, py = run_both(tmp_path / "dev", stub_path, ["start", "dev", "--llm"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash
    calls = [line for line in bash["calls"].splitlines() if line.startswith("docker ")]
    assert calls[-2].endswith("up --build -d --remove-orphans")
    assert calls[-1] == "docker compose --profile llm --profile seaweedfs watch --no-up"
    for impl in ("bash", "python"):
        checkout = (tmp_path / "dev" / impl).resolve()
        key = hashlib.sha256(str(checkout).encode()).hexdigest()[:12]
        state = tmp_path / "dev" / "state" / "nemesis" / "deployments" / key
        assert (state / "dev-watch.pid").read_text().strip().isdigit(), impl
        assert (state / "dev-watch.log").is_file(), impl
    bash, py = run_both(tmp_path / "prod", stub_path, ["start", "prod"], env_content=env_template("x"))
    assert bash["rc"] == 0 and py == bash and " watch " not in bash["calls"]


@pytest.mark.parametrize("action", ["start", "stop", "clean"])
@pytest.mark.parametrize("impl", ["bash", "python"])
def test_both_end_the_watcher_an_earlier_dev_start_left(tmp_path, stub_path, impl, action):
    """Only that watcher: a pid that has since gone to another process is left alone."""
    watcher = subprocess.Popen(["bash", "-c", 'exec -a "docker compose watch" sleep 60'])
    other = subprocess.Popen(["sleep", "60"])
    try:
        for proc, name in ((watcher, "watcher"), (other, "other")):
            checkout = make_checkout(tmp_path / name / impl, env_template("x"))
            key = hashlib.sha256(str(checkout.resolve()).encode()).hexdigest()[:12]
            state = tmp_path / name / "state" / "nemesis" / "deployments" / key
            state.mkdir(parents=True)
            (state / "dev-watch.pid").write_text(f"{proc.pid}\n")
            env = {
                "PATH": f"{stub_path}:/usr/bin:/bin",
                "HOME": str(tmp_path),
                "XDG_CONFIG_HOME": str(tmp_path / "xdg"),
                "XDG_STATE_HOME": str(tmp_path / name / "state"),
                "STUB_LOG": str(tmp_path / f"{name}-{impl}.log"),
                "NEMESIS_ENRICHMENT_REPLICAS": "1",
            }
            if impl == "bash":
                rc = subprocess.run(
                    [str(checkout / "tools" / "nemesis-ctl.sh"), action, "prod"],
                    env=env,
                    capture_output=True,
                    check=False,
                ).returncode
            else:
                saved = os.environ.copy()
                os.environ.clear()
                os.environ.update(env)
                try:
                    rc = CliRunner().invoke(cli, [action, "prod", "--project-dir", str(checkout)]).exit_code
                finally:
                    os.environ.clear()
                    os.environ.update(saved)
            assert rc == 0
            assert not (state / "dev-watch.pid").exists()
        assert watcher.wait(timeout=10) is not None
        assert other.poll() is None
    finally:
        for proc in (watcher, other):
            proc.kill()
            proc.wait()


# --- The script's --env-file / NEMESIS_ENV_FILE: an alternate settings file in place of the checkout's .env ---


def run_script(tmp_path, stub_path, args, *, cwd=None, extra_env=None):
    """Run the script in a checkout whose .env differs from the alternate file the tests point it at."""
    checkout = tmp_path / "checkout"
    if not checkout.exists():
        make_checkout(checkout, env_template("x").replace("pg-pass-1", "checkout-pw"))
    log = tmp_path / "script.log"
    log.touch()
    proc = subprocess.run(
        [str(checkout / "tools" / "nemesis-ctl.sh"), *args],
        env={
            "PATH": f"{stub_path}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "XDG_STATE_HOME": str(tmp_path / "state"),
            "STUB_LOG": str(log),
            **(extra_env or {}),
        },
        cwd=cwd or tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0 and args[:2] == ["start", "dev"]:
        wait_for_watcher(log)
    return proc, log.read_text(), checkout


def alternate_env(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(env_template("x").replace("pg-pass-1", "alt-pw"))
    path.chmod(0o600)
    return path


@pytest.mark.parametrize(
    "args",
    [
        ["start", "prod", "--env-file", "conf/dev.env"],
        ["start", "prod", "--env-file=conf/dev.env", "--build"],
        ["--env-file", "conf/dev.env", "start", "prod"],
        ["start", "--env-file", "conf/dev.env", "prod", "--monitoring"],
    ],
    ids=" ".join,
)
def test_script_start_reads_and_fills_the_env_file_given(tmp_path, stub_path, args):
    alt = alternate_env(tmp_path / "caller" / "conf" / "dev.env")
    before = (tmp_path / "checkout").exists()
    proc, calls, checkout = run_script(tmp_path, stub_path, args, cwd=tmp_path / "caller")
    assert not before
    assert proc.returncode == 0, proc.stderr
    # Relative to the caller's directory, passed to compose in place of .env
    assert f"docker compose --env-file {alt} " in calls
    assert "POSTGRES_PASSWORD_URLENC=alt-pw" in calls
    # The alternate file got the generated secrets; the checkout's .env is untouched
    assert not re.search(r"(?m)^[^#]*<[0-9]+_CHAR_RANDOM_STRING>", alt.read_text())
    assert f"Generated a random HASURA_ADMIN_SECRET in {alt}." in proc.stdout
    assert "<32_CHAR_RANDOM_STRING>" in (checkout / ".env").read_text()


def test_script_takes_the_env_file_from_nemesis_env_file(tmp_path, stub_path):
    alt = alternate_env(tmp_path / "var.env")
    proc, calls, _ = run_script(tmp_path, stub_path, ["start", "prod"], extra_env={"NEMESIS_ENV_FILE": str(alt)})
    assert proc.returncode == 0, proc.stderr
    assert f"docker compose --env-file {alt} " in calls
    assert "POSTGRES_PASSWORD_URLENC=alt-pw" in calls


def test_script_env_file_flag_wins_over_the_variable(tmp_path, stub_path):
    flag = alternate_env(tmp_path / "flag.env")
    proc, calls, _ = run_script(
        tmp_path,
        stub_path,
        ["start", "prod", "--env-file", str(flag)],
        extra_env={"NEMESIS_ENV_FILE": str(tmp_path / "missing.env")},
    )
    assert proc.returncode == 0, proc.stderr
    assert f"--env-file {flag} " in calls and "missing.env" not in calls


def test_script_without_env_file_uses_the_checkout_env(tmp_path, stub_path):
    proc, calls, _ = run_script(tmp_path, stub_path, ["start", "prod"], extra_env={"NEMESIS_ENV_FILE": ""})
    assert proc.returncode == 0, proc.stderr
    assert "--env-file" not in calls
    assert "POSTGRES_PASSWORD_URLENC=checkout-pw" in calls


@pytest.mark.parametrize("action", ["stop", "clean"])
def test_script_stop_and_clean_pass_the_env_file(tmp_path, stub_path, action):
    alt = alternate_env(tmp_path / "dev.env")
    before = alt.read_text()
    proc, calls, _ = run_script(tmp_path, stub_path, [action, "prod", "--env-file", str(alt)])
    assert proc.returncode == 0, proc.stderr
    assert f"docker compose --env-file {alt} " in calls and " down " in calls
    assert alt.read_text() == before  # stop and clean never write secrets


def test_script_dev_watcher_uses_the_env_file(tmp_path, stub_path):
    alt = alternate_env(tmp_path / "dev.env")
    proc, calls, _ = run_script(tmp_path, stub_path, ["start", "dev", "--env-file", str(alt)])
    assert proc.returncode == 0, proc.stderr
    assert re.search(rf"(?m)^docker compose --env-file {re.escape(str(alt))} .* watch --no-up$", calls)


@pytest.mark.parametrize("action", ["start", "stop", "clean"])
@pytest.mark.parametrize("source", ["flag", "variable"])
def test_script_refuses_a_missing_env_file(tmp_path, stub_path, action, source):
    missing = tmp_path / "caller" / "nope.env"
    missing.parent.mkdir()
    args, extra = [action, "prod"], {}
    if source == "flag":
        args += ["--env-file", "nope.env"]
    else:
        extra = {"NEMESIS_ENV_FILE": "nope.env"}
    proc, calls, _ = run_script(tmp_path, stub_path, args, cwd=missing.parent, extra_env=extra)
    assert proc.returncode == 1
    assert f"Configuration file '{missing}' not found" in proc.stderr
    assert calls == ""


@pytest.mark.parametrize("args", [["start", "prod", "--env-file"], ["start", "prod", "--env-file="]], ids=" ".join)
def test_script_refuses_an_env_file_flag_without_a_path(tmp_path, stub_path, args):
    proc, calls, _ = run_script(tmp_path, stub_path, args)
    assert proc.returncode == 1
    assert "--env-file needs a path" in proc.stderr
    assert calls == ""


def test_script_refuses_a_directory_as_env_file(tmp_path, stub_path):
    proc, calls, _ = run_script(tmp_path, stub_path, ["start", "prod", "--env-file", str(tmp_path)])
    assert proc.returncode == 1
    assert f"Configuration file '{tmp_path}' not found" in proc.stderr
    assert calls == ""


# --- Service names: start/stop/clean of some services only ---

# The services `docker compose config --services` lists, and the config `docker compose config` prints (in compose's
# canonical layout), for the stub
STUB_SERVICES = "postgres scheduler scheduler-init web-api web-api-dapr frontend file-enrichment file-enrichment-dapr"
STUB_CONFIG = """\
name: nemesis
services:
  file-enrichment:
    image: file-enrichment
  file-enrichment-dapr:
    network_mode: service:file-enrichment
  frontend:
    depends_on:
      postgres:
        condition: service_started
        required: true
  postgres:
    volumes:
      - type: volume
        source: postgres_data
        target: /var/lib/postgresql
        volume: {}
  scheduler:
    volumes:
      - type: volume
        source: scheduler_data
        target: /data
        volume: {}
  scheduler-init:
    volumes:
      - type: volume
        source: scheduler_data
        target: /data
        volume: {}
  web-api:
    environment:
      LOG_LEVEL: INFO
    volumes:
      - type: bind
        source: /srv/containers
        target: /mounted-containers
        bind: {}
      - type: volume
        source: web_api_cache
        target: /cache
        volume: {}
      - type: volume
        source: shared_external
        target: /external
        volume: {}
  web-api-dapr:
    network_mode: service:web-api
  grafana:
    profiles:
      - monitoring
    volumes:
      - type: volume
        source: grafana_data
        target: /var/lib/grafana
        volume: {}
networks:
  internal:
    name: nemesis_internal
volumes:
  grafana_data:
    name: nemesis_grafana_data
  postgres_data:
    name: nemesis_postgres_data
  scheduler_data:
    name: nemesis_scheduler_data
  shared_external:
    name: shared_external
    external: true
  web_api_cache:
    name: nemesis_web_api_cache
"""


def run_services(tmp_path, stub_path, args, **kwargs):
    config = tmp_path / "stub-config.yaml"
    config.write_text(STUB_CONFIG)
    extra_env = {"STUB_SERVICES": STUB_SERVICES, "STUB_CONFIG": str(config)}
    return run_both(tmp_path, stub_path, args, env_content=env_template("x"), extra_env=extra_env, **kwargs)


def compose_calls(calls: str, subcommand: str) -> list[str]:
    """The recorded docker calls (without their variables) that run SUBCOMMAND."""
    return [line for line in calls.splitlines() if line.startswith("docker ") and f" {subcommand}" in line]


@pytest.mark.parametrize("environment", ["dev", "prod"])
def test_script_clears_volumes_before_starting(tmp_path, stub_path, environment):
    settings = alternate_env(tmp_path / "reset.env")
    proc, calls, _ = run_script(
        tmp_path,
        stub_path,
        ["start", environment, "--clear-volumes", "--build", "--monitoring", "--env-file", str(settings)],
    )
    assert proc.returncode == 0, proc.stderr
    commands = [line for line in calls.splitlines() if line.startswith("docker ")]
    down, up, *watch = commands
    assert all(f"--env-file {settings} --profile monitoring" in command for command in commands)
    assert "--profile pii --profile ocr" in down
    assert down.endswith(" down --volumes --remove-orphans")
    assert "--profile pii" not in up and "--profile ocr" not in up
    assert up.endswith(" up --build -d --remove-orphans")
    if environment == "dev":
        assert len(watch) == 1 and watch[0].endswith(" watch --no-up")
    else:
        assert watch == [] and "-f compose.prod.build.yaml" in up


def test_script_clear_volumes_limits_reset_to_selected_services(tmp_path, stub_path):
    config = tmp_path / "stub-config.yaml"
    config.write_text(STUB_CONFIG)
    proc, calls, _ = run_script(
        tmp_path,
        stub_path,
        ["start", "prod", "web-api", "scheduler", "--clear-volumes"],
        extra_env={"STUB_SERVICES": STUB_SERVICES, "STUB_CONFIG": str(config)},
    )
    assert proc.returncode == 0, proc.stderr
    list_services, config_query, remove, delete, start = [
        line for line in calls.splitlines() if line.startswith("docker ")
    ]
    assert list_services.endswith(" config --services")
    assert " --profile \\*" in config_query and config_query.endswith(" config")
    assert remove.endswith(" rm --stop --force --volumes web-api web-api-dapr scheduler")
    assert delete == "docker volume rm --force nemesis_web_api_cache"
    assert start.endswith(" up -d web-api web-api-dapr scheduler")


@pytest.mark.parametrize("action", ["stop", "clean"])
def test_script_rejects_clear_volumes_without_start(tmp_path, stub_path, action):
    proc, calls, _ = run_script(tmp_path, stub_path, [action, "prod", "--clear-volumes"])
    assert proc.returncode == 1
    assert "--clear-volumes flag can only be used with the 'start' action" in proc.stderr
    assert calls == ""


@pytest.mark.parametrize("args", [["start", "prod", "--seed"], ["stop", "dev", "--seed"]], ids=" ".join)
def test_script_seeds_the_development_accounts_on_a_dev_start_only(tmp_path, stub_path, args):
    proc, calls, _ = run_script(tmp_path, stub_path, args)
    assert proc.returncode == 1
    assert "--seed flag can only be used with 'start dev'" in proc.stderr
    assert calls == ""


def test_script_does_not_start_if_clearing_volumes_fails(tmp_path, stub_path):
    proc, calls, _ = run_script(tmp_path, stub_path, ["start", "prod", "--clear-volumes"], extra_env={"STUB_EXIT": "3"})
    assert proc.returncode == 3
    assert len(compose_calls(calls, "down")) == 1
    assert compose_calls(calls, "up") == []


def test_both_start_only_the_services_named_with_their_sidecars(tmp_path, stub_path):
    bash, py = run_services(tmp_path, stub_path, ["start", "prod", "frontend", "--build", "web-api"])
    assert bash["rc"] == 0 and py == bash
    [up] = compose_calls(bash["calls"], "up")
    # Each one's sidecar comes along; --remove-orphans would remove containers this start doesn't name
    assert up.endswith(" -f compose.prod.build.yaml up --build -d frontend web-api web-api-dapr")
    [query] = compose_calls(bash["calls"], "config")
    assert query.endswith(" -f compose.yaml -f compose.prod.build.yaml config --services")


def test_both_take_the_replicas_with_their_service(tmp_path, stub_path):
    """file-enrichment's replicas (the CLI's override adds them) and their sidecars come along."""
    config = tmp_path / "stub-config.yaml"
    config.write_text(STUB_CONFIG)
    services = STUB_SERVICES + " file-enrichment-2 file-enrichment-2-dapr"
    bash, py = run_both(
        tmp_path, stub_path, ["stop", "prod", "file-enrichment"], env_content=env_template("x"),
        extra_env={"STUB_SERVICES": services, "STUB_CONFIG": str(config)},
    )  # fmt: skip
    assert bash["rc"] == 0 and py == bash
    [down] = compose_calls(bash["calls"], "down")
    assert down.endswith(" down file-enrichment file-enrichment-dapr file-enrichment-2 file-enrichment-2-dapr")


def test_both_stop_only_the_services_named(tmp_path, stub_path):
    bash, py = run_services(tmp_path, stub_path, ["stop", "prod", "web-api", "web-api-dapr", "frontend"])
    assert bash["rc"] == 0 and py == bash
    [down] = compose_calls(bash["calls"], "down")
    assert down.endswith(" -f compose.yaml down web-api web-api-dapr frontend")


def test_both_clean_the_services_named_and_the_volumes_only_they_use(tmp_path, stub_path):
    bash, py = run_services(tmp_path, stub_path, ["clean", "prod", "web-api", "scheduler"])
    assert bash["rc"] == 0 and py == bash
    [rm] = compose_calls(bash["calls"], "rm --stop")
    assert rm.endswith(" -f compose.yaml rm --stop --force --volumes web-api web-api-dapr scheduler")
    # Ownership comes from every service with every profile enabled
    [_, config] = compose_calls(bash["calls"], "config")
    assert config.startswith("docker compose --profile \\* --profile seaweedfs") and config.endswith(" config")
    # Not scheduler_data (scheduler-init uses it too), the external volume or another service's
    assert compose_calls(bash["calls"], "volume") == ["docker volume rm --force nemesis_web_api_cache"]
    assert "--volumes --remove-orphans" not in bash["calls"]


def test_both_clean_a_service_without_volumes_of_its_own(tmp_path, stub_path):
    bash, py = run_services(tmp_path, stub_path, ["clean", "prod", "frontend"], output=True)
    assert bash["rc"] == 0 and py["rc"] == 0 and py["calls"] == bash["calls"]
    assert compose_calls(bash["calls"], "volume") == []
    for result in (bash, py):
        assert "No named volume belongs to these services alone; none removed." in result["output"]


@pytest.mark.parametrize("action", ["start", "stop", "clean"])
def test_both_refuse_an_unknown_service_before_acting(tmp_path, stub_path, action):
    bash, py = run_services(tmp_path, stub_path, [action, "prod", "web-api", "grafana", "nope"], output=True)
    assert bash["rc"] != 0 and py["rc"] != 0
    assert bash["calls"] == py["calls"]
    # Only the services were listed: nothing was started, stopped or removed
    assert [line.rsplit(" ", 1)[-1] for line in compose_calls(bash["calls"], "")] == ["--services"]
    for result in (bash, py):
        assert "Unknown service(s): grafana, nope." in result["output"]
        assert (
            "need its flag, e.g. --monitoring): file-enrichment, file-enrichment-dapr, frontend, postgres"
            in (result["output"])
        )


@pytest.mark.parametrize("action", ["start", "stop", "clean"])
def test_both_list_no_services_without_names(tmp_path, stub_path, action):
    bash, py = run_services(tmp_path, stub_path, [action, "prod"])
    assert bash["rc"] == 0 and py == bash
    assert compose_calls(bash["calls"], "config") == []
