"""nemesis_cli.ctl.envfile must read and write .env exactly like tools/lib/env_secrets.sh."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest
from nemesis_cli.ctl import envfile

REPO = Path(__file__).resolve().parents[3]
ENV_SECRETS_SH = REPO / "tools" / "lib" / "env_secrets.sh"

needs_bash = pytest.mark.skipif(
    shutil.which("bash") is None or not ENV_SECRETS_SH.is_file(), reason="bash or env_secrets.sh unavailable"
)


def bash(script: str, *args: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        ["bash", "-c", f'set -euo pipefail; source "{ENV_SECRETS_SH}"; {script}', "bash", *args],
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": "/usr/bin:/bin", **(env or {})},
    )
    return result.stdout


VALUE_LINES = [
    "plain",
    '"quoted"',
    "'single'",
    '"with # hash" # comment',
    "unquoted # comment",
    "unquoted#nocomment",
    "  padded  ",
    " # only a comment",
    "",
    '"a"b"',
    '"x" trailing',
    "p@ss:w/rd%",
    "tab\t# comment",
    "'it''s'",
    "sk-abc=def",
]


@needs_bash
@pytest.mark.parametrize("raw", VALUE_LINES)
def test_env_file_value_matches_bash(tmp_path, raw):
    env = tmp_path / ".env"
    env.write_text(f"OTHER=1\nNAME={raw}\n")
    expected = bash('env_file_value "$1" NAME', str(env)).removesuffix("\n")
    assert envfile.env_file_value(env, "NAME") == expected


@needs_bash
def test_last_assignment_wins_and_indented_lines_count(tmp_path):
    env = tmp_path / ".env"
    env.write_text('NAME="first"\n  NAME=second\n# NAME=commented\nNAMEX=other\n')
    assert envfile.env_file_value(env, "NAME") == "second"
    assert bash('env_file_value "$1" NAME', str(env)) == "second\n"


def test_missing_name_or_file_is_empty(tmp_path):
    env = tmp_path / ".env"
    assert envfile.env_file_value(env, "NAME") == ""
    env.write_text("OTHER=1\n")
    assert envfile.env_file_value(env, "NAME") == ""


@needs_bash
@pytest.mark.parametrize(
    "content",
    ["A=1\nNAME=old\nB=2\n", "A=1\n  NAME=old\nNAME=again\n", "A=1\n", "A=1", ""],
    ids=["rewrite", "rewrite-all", "append", "append-no-newline", "empty"],
)
def test_set_env_file_value_matches_bash(tmp_path, content):
    py, sh = tmp_path / "py.env", tmp_path / "sh.env"
    py.write_text(content)
    sh.write_text(content)
    envfile.set_env_file_value(py, "NAME", "new value")
    bash('set_env_file_value "$1" NAME "new value"', str(sh))
    assert py.read_text() == sh.read_text()
    assert py.stat().st_mode & 0o777 == 0o600


@needs_bash
@pytest.mark.parametrize("value", ["simple", "p@ss:w/rd #1", "ünïcode", "a b+c~d.e_f-g"])
def test_url_encode_matches_bash(value):
    assert envfile.url_encode(value) == bash('url_encode "$1"', value)


def test_url_encoded_credentials_prefers_environment(tmp_path):
    env = tmp_path / ".env"
    env.write_text('POSTGRES_USER="nemesis"\nPOSTGRES_PASSWORD="p@ss word"\n')
    result = envfile.url_encoded_credentials(
        env, ["POSTGRES_USER", "POSTGRES_PASSWORD", "RABBITMQ_USER"], {"POSTGRES_USER": "from:env"}
    )
    assert result == {"POSTGRES_USER_URLENC": "from%3Aenv", "POSTGRES_PASSWORD_URLENC": "p%40ss%20word"}


def test_url_encoded_credentials_rejects_dollar(tmp_path):
    env = tmp_path / ".env"
    env.write_text('POSTGRES_PASSWORD="a$b"\nRABBITMQ_PASSWORD="c$d"\n')
    with pytest.raises(envfile.EnvFileError, match="POSTGRES_PASSWORD RABBITMQ_PASSWORD"):
        envfile.url_encoded_credentials(env, ["POSTGRES_PASSWORD", "RABBITMQ_PASSWORD"], {})


ENV_WITH_PLACEHOLDERS = """\
# A comment keeps its <16_CHAR_RANDOM_STRING>
KEEP="mine"
SECRET="<32_CHAR_RANDOM_STRING>"
  INDENTED=<12_CHAR_RANDOM_STRING>
SALT="sk-<20_CHAR_RANDOM_STRING>"
TWO="<10_CHAR_RANDOM_STRING>-<10_CHAR_RANDOM_STRING>"
"""


def _check_filled(text: str) -> dict[str, str]:
    lines = text.splitlines()
    assert lines[0] == "# A comment keeps its <16_CHAR_RANDOM_STRING>" and lines[1] == 'KEEP="mine"'
    assert "RANDOM_STRING" not in "\n".join(lines[1:])
    values = {
        "SECRET": re.fullmatch(r'SECRET="([A-Za-z0-9]{32})"', lines[2]),
        "INDENTED": re.fullmatch(r"  INDENTED=([A-Za-z0-9]{12})", lines[3]),
        "SALT": re.fullmatch(r'SALT="sk-([A-Za-z0-9]{20})"', lines[4]),
        "TWO": re.fullmatch(r'TWO="([A-Za-z0-9]{10})-([A-Za-z0-9]{10})"', lines[5]),
    }
    assert all(values.values()), lines
    assert values["TWO"].group(1) != values["TWO"].group(2)
    return {name: m.group(1) for name, m in values.items()}


def test_fill_random_placeholders(tmp_path, capsys):
    env = tmp_path / ".env"
    env.write_text(ENV_WITH_PLACEHOLDERS)
    env.chmod(0o644)
    assert envfile.fill_random_placeholders(env) == ["SECRET", "INDENTED", "SALT", "TWO"]
    values = _check_filled(env.read_text())
    out = capsys.readouterr().out
    assert "Generated a random SECRET in .env." in out
    assert not any(value in out for value in values.values())  # never printed
    assert env.stat().st_mode & 0o777 == 0o600
    # Filled once: a second start keeps the values
    before = env.read_text()
    assert envfile.fill_random_placeholders(env) == [] and env.read_text() == before


@pytest.mark.parametrize("n", [4, 300])
def test_fill_random_placeholders_refuses_odd_lengths(tmp_path, n):
    env = tmp_path / ".env"
    env.write_text(f'SECRET="<{n}_CHAR_RANDOM_STRING>"\n')
    with pytest.raises(envfile.EnvFileError, match="8 to 256"):
        envfile.fill_random_placeholders(env)
    assert f"<{n}_CHAR_RANDOM_STRING>" in env.read_text()


def test_fill_random_placeholders_without_a_file(tmp_path):
    assert envfile.fill_random_placeholders(tmp_path / "missing") == []


@needs_bash
def test_bash_fills_placeholders_the_same_way(tmp_path):
    env = tmp_path / ".env"
    env.write_text(ENV_WITH_PLACEHOLDERS)
    out = bash('fill_random_placeholders "$1"', str(env))
    _check_filled(env.read_text())
    # The script names the file it wrote (--env-file may point elsewhere)
    assert out.splitlines() == [f"Generated a random {n} in {env}." for n in ("SECRET", "INDENTED", "SALT", "TWO")]
    assert env.stat().st_mode & 0o777 == 0o600


COMPOSE_SAMPLE = """\
services:
  app:
    # - IGNORED=${COMMENTED_OUT:?}
    environment:
      - A=${A:?A must be set}
      - B=${B?may be empty}
      - C=${C:-default}
      - URL=postgresql://${USER_URLENC:-${PG_USER:?}}@${HOST:?host}:5432
      - BOTH=${B:?}
      - ADMIN=${NEMESIS_USER:?}
      - ADMIN_PASSWORD=${NEMESIS_PASSWORD:?}
      - S3=${S3_KEY?}
"""


def test_required_compose_settings(tmp_path):
    compose = tmp_path / "compose.yaml"
    compose.write_text(COMPOSE_SAMPLE)
    assert envfile.required_compose_settings(compose) == {
        "A": True, "B": True, "PG_USER": True, "HOST": True, "NEMESIS_USER": True, "NEMESIS_PASSWORD": True,
        "S3_KEY": False,
    }  # fmt: skip
    assert envfile.required_compose_settings(tmp_path / "none.yaml") == {}


@needs_bash
def test_bash_reads_the_same_required_settings(tmp_path):
    compose = tmp_path / "compose.yaml"
    compose.write_text(COMPOSE_SAMPLE)
    lines = bash('required_compose_settings "$1"', str(compose)).split()
    from_bash = {}
    for entry in lines:  # "NAME:" must not be empty; "NAME" may be
        name = entry.rstrip(":")
        from_bash[name] = from_bash.get(name, False) or entry.endswith(":")
    assert from_bash == envfile.required_compose_settings(compose)


@pytest.mark.parametrize(
    ("content", "environ", "missing"),
    [
        ('A="a"\nB="b"\nPG_USER="u"\nHOST="h"\nS3_KEY=""\nNEMESIS_USER="n"\nNEMESIS_PASSWORD="p"\n', {}, []),
        # Empty where a value is required; S3_KEY may be empty but must be listed
        ('A=""\nB="b"\nPG_USER="u"\nHOST="h"\nNEMESIS_USER="n"\n', {}, ["A", "NEMESIS_PASSWORD", "S3_KEY"]),
        # The shell environment counts too (as for compose), even an empty S3_KEY
        ("", {"A": "a", "B": "b", "PG_USER": "u", "HOST": "h", "S3_KEY": "", "NEMESIS_USER": "n",
              "NEMESIS_PASSWORD": "p"}, []),
        ("", {}, ["A", "B", "HOST", "NEMESIS_PASSWORD", "NEMESIS_USER", "PG_USER", "S3_KEY"]),
    ],
)  # fmt: skip
def test_missing_settings(tmp_path, content, environ, missing):
    compose = tmp_path / "compose.yaml"
    compose.write_text(COMPOSE_SAMPLE)
    env = tmp_path / ".env"
    env.write_text(content)
    assert envfile.missing_settings(env, compose, environ) == missing
    if missing:
        with pytest.raises(envfile.EnvFileError, match="have no default and must be set") as info:
            envfile.check_required_settings(env, compose, environ)
        assert info.value.args[0].splitlines()[1:] == [f"  {name}" for name in missing]
    else:
        envfile.check_required_settings(env, compose, environ)
    if shutil.which("bash") and ENV_SECRETS_SH.is_file():
        # tools/lib/env_secrets.sh reports the same settings
        result = subprocess.run(
            ["bash", "-c", f'set -euo pipefail; source "{ENV_SECRETS_SH}"; check_required_settings "$1" "$2"', "bash",
             str(env), str(compose)],
            capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", **environ}, check=False,
        )  # fmt: skip
        assert (result.returncode == 0) == (not missing)
        reported = [line.strip() for line in result.stderr.splitlines()[1:]]
        assert sorted(reported) == missing


def test_settings_start_derives_are_not_required_in_env_file(tmp_path):
    """compose requires the S3 keys, S3 proxy and Dapr trust anchors (a plain `docker compose up` must fail without
    them), but start derives them after its check: neither check asks .env for them, both still ask for the rest."""
    compose = tmp_path / "compose.yaml"
    compose.write_text(
        "    environment:\n"
        "      - S3_ACCESS_KEY=${S3_ACCESS_KEY_WEB_API:?start Nemesis}\n"
        "      - S3_SECRET_KEY=${S3_SECRET_KEY_WEB_API:?start Nemesis}\n"
        "      - S3_PROXY_URL=${S3_PROXY_URL?start Nemesis}\n"
        "      - DAPR_TRUST_ANCHORS=${DAPR_TRUST_ANCHORS:?start Nemesis}\n"
        "      - S3_ACCESS_KEY_BASE=${S3_ACCESS_KEY:?S3_ACCESS_KEY must be set}\n"
    )
    env = tmp_path / ".env"
    env.write_text("")
    assert envfile.is_derived_setting("S3_SECRET_KEY_FILE_ENRICHMENT")
    assert not envfile.is_derived_setting("S3_SECRET_KEY")
    assert envfile.missing_settings(env, compose, {}) == ["S3_ACCESS_KEY"]
    if shutil.which("bash") and ENV_SECRETS_SH.is_file():
        result = subprocess.run(
            ["bash", "-c", f'set -euo pipefail; source "{ENV_SECRETS_SH}"; check_required_settings "$1" "$2"', "bash",
             str(env), str(compose)],
            capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, check=False,
        )  # fmt: skip
        assert result.returncode == 1
        assert [line.strip() for line in result.stderr.splitlines()[1:]] == ["S3_ACCESS_KEY"]


def test_the_repo_env_example_has_every_required_setting():
    compose, example = REPO / "compose.yaml", REPO / "env.example"
    if not compose.is_file():
        pytest.skip("not in a Nemesis checkout")
    assert envfile.missing_settings(example, compose, {}) == []


def test_placeholders_only_for_unset(tmp_path):
    env = tmp_path / ".env"
    env.write_text('A="set"\nB=""\nE=""\n')
    # True: ${NAME:?} (must not be empty); False: ${NAME?} (an empty value in .env or the environment counts)
    required = {"A": True, "B": True, "C": True, "D": False, "E": False, "F": False}
    assert envfile.placeholders_for_compose_down(env, required, {"C": "shell", "F": ""}) == {
        "B": "unused-by-compose-down",
        "D": "unused-by-compose-down",
    }
    assert envfile.placeholders_for_compose_down(tmp_path / "missing", {"A": True}, {}) == {
        "A": "unused-by-compose-down"
    }


def test_warn_if_env_file_shared(tmp_path, capsys):
    env = tmp_path / ".env"
    env.write_text("")
    env.chmod(0o644)
    envfile.warn_if_env_file_shared(env)
    assert "mode 644" in capsys.readouterr().err
    env.chmod(0o600)
    envfile.warn_if_env_file_shared(env)
    assert capsys.readouterr().err == ""


def test_renamed_names_warn_from_env_file_or_environment(tmp_path, capsys):
    env = tmp_path / ".env"
    env.write_text("# DOCUMENTCONVERSION_WORKERS=3 in a comment doesn't count\n  DOCUMENTCONVERSION_WORKERS=3\n")
    envfile.warn_renamed_names(env, {})
    assert (
        "DOCUMENTCONVERSION_WORKERS is no longer read: it was renamed; set DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS"
        in (capsys.readouterr().err)
    )
    env.write_text("DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS=3\n# DOCUMENTCONVERSION_WORKERS=3\n")
    assert envfile.renamed_names_in_use(env, {}) == []
    assert envfile.renamed_names_in_use(tmp_path / "missing", {"DOCUMENTCONVERSION_WORKERS": "3"}) == [
        ("DOCUMENTCONVERSION_WORKERS", "DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS")
    ]


# --- the object store (STORAGE_BACKEND) ---

BUNDLED = 'STORAGE_BACKEND="seaweedfs"\nS3_ENDPOINT="http://seaweedfs:8333"\nEGRESS_PROXY_STORAGE_PASSWORD="p@ss"\n'


def _external(endpoint: str, extra: str = "") -> str:
    return f'STORAGE_BACKEND="s3"\nS3_ENDPOINT="{endpoint}"\nEGRESS_PROXY_STORAGE_PASSWORD="p@ss"\n{extra}'


@pytest.mark.parametrize(
    ("content", "environ", "backend", "env"),
    [
        (BUNDLED, {}, "seaweedfs", {"S3_PROXY_URL": "", "EGRESS_PROXY_STORAGE_ALLOW": ""}),
        (
            _external("https://s3.us-east-1.amazonaws.com"),
            {},
            "s3",
            {
                "S3_PROXY_URL": "http://storage:p%40ss@egress-proxy:3129",
                "EGRESS_PROXY_STORAGE_ALLOW": "s3.us-east-1.amazonaws.com",
                "EGRESS_PROXY_STORAGE_PORTS": "443",
            },
        ),
        (
            _external("http://10.0.0.5:9000/"),
            {},
            "s3",
            {
                "S3_PROXY_URL": "http://storage:p%40ss@egress-proxy:3129",
                "EGRESS_PROXY_STORAGE_ALLOW": "10.0.0.5",
                "EGRESS_PROXY_STORAGE_PORTS": "9000",
            },
        ),
        (_external("http://MinIO.Corp:80"), {}, "s3",
         {"S3_PROXY_URL": "http://storage:p%40ss@egress-proxy:3129", "EGRESS_PROXY_STORAGE_ALLOW": "minio.corp",
          "EGRESS_PROXY_STORAGE_PORTS": "80"}),
        # An allowlist or ports set in .env or the environment win
        (
            _external("http://10.0.0.5:9000", 'EGRESS_PROXY_STORAGE_ALLOW="10.0.0.5,10.0.0.6"\n'),
            {"EGRESS_PROXY_STORAGE_PORTS": "9000,9001"},
            "s3",
            {"S3_PROXY_URL": "http://storage:p%40ss@egress-proxy:3129"},
        ),
        # The environment (or nemesis.toml's [storage]) wins over .env
        (BUNDLED, {"STORAGE_BACKEND": "s3", "S3_ENDPOINT": "https://r2.example"}, "s3",
         {"S3_PROXY_URL": "http://storage:p%40ss@egress-proxy:3129", "EGRESS_PROXY_STORAGE_ALLOW": "r2.example",
          "EGRESS_PROXY_STORAGE_PORTS": "443"}),
    ],
)  # fmt: skip
def test_storage_environment(tmp_path, content, environ, backend, env):
    env_file = tmp_path / ".env"
    env_file.write_text(content)
    got_backend, got = envfile.storage_environment(env_file, environ)
    keys = {name: got.pop(name) for name in list(got) if name.startswith(("S3_ACCESS_KEY_", "S3_SECRET_KEY_"))}
    assert (got_backend, got) == (backend, env)
    assert keys == envfile.s3_service_keys(backend, "", "")


def test_each_service_gets_its_own_s3_keys_from_the_bundled_store(tmp_path):
    """The bundled store: access key "<S3_ACCESS_KEY>-<service>", secret key sha256("<service>:<S3_SECRET_KEY>"), the
    entrypoint's derivation (checked against it in test_compose_security)."""
    env_file = tmp_path / ".env"
    env_file.write_text(BUNDLED + 'S3_ACCESS_KEY="nemesis"\nS3_SECRET_KEY="master123"\n')
    _, env = envfile.storage_environment(env_file, {})
    assert env["S3_ACCESS_KEY_WEB_API"] == "nemesis-web-api"
    assert env["S3_SECRET_KEY_WEB_API"] == "22412a296eca19961fd90ffd6d97564395290420d4fcbe48c8fe558fee36ac8e"
    assert env["S3_ACCESS_KEY_HOUSEKEEPING"] == "nemesis-housekeeping"
    secrets = [env[f"S3_SECRET_KEY_{s.upper().replace('-', '_')}"] for s in envfile.S3_SERVICES]
    assert len(set(secrets)) == len(envfile.S3_SERVICES) and "master123" not in secrets


def test_an_external_store_gives_every_service_its_keys(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(_external("https://s3.example") + 'S3_ACCESS_KEY="AKIA"\nS3_SECRET_KEY="shh"\n')
    _, env = envfile.storage_environment(env_file, {"S3_SECRET_KEY": "from-env"})
    for service in envfile.S3_SERVICES:
        suffix = service.upper().replace("-", "_")
        assert (env[f"S3_ACCESS_KEY_{suffix}"], env[f"S3_SECRET_KEY_{suffix}"]) == ("AKIA", "from-env")


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (BUNDLED.replace('seaweedfs"\nS3', 'minio"\nS3'), "STORAGE_BACKEND must be 'seaweedfs' (bundled) or 's3'"),
        ('S3_ENDPOINT="http://seaweedfs:8333"\n', "STORAGE_BACKEND must be"),
        (BUNDLED.replace("http://seaweedfs:8333", "seaweedfs:8333"), "S3_ENDPOINT must be an http:// or https:// URL"),
        (BUNDLED.replace("http://seaweedfs:8333", "https://host/bucket"), "S3_ENDPOINT must be an http:// or https://"),
        (BUNDLED.replace("http://seaweedfs:8333", "http://host:70000"), "S3_ENDPOINT must be an http:// or https://"),
        (BUNDLED.replace("http://seaweedfs:8333", "http://10.0.0.5:9000"), "STORAGE_BACKEND=seaweedfs is the bundled"),
        (_external("http://seaweedfs:8333"), "STORAGE_BACKEND=s3 is an external store"),
    ],
)
def test_storage_environment_errors(tmp_path, content, message):
    env_file = tmp_path / ".env"
    env_file.write_text(content)
    with pytest.raises(envfile.EnvFileError, match=re.escape(message)):
        envfile.storage_environment(env_file, {})


@needs_bash
@pytest.mark.parametrize(
    "content",
    [
        BUNDLED,
        _external("https://s3.us-east-1.amazonaws.com"),
        _external("http://10.0.0.5:9000/", 'EGRESS_PROXY_STORAGE_PORTS="9000,9001"\n'),
        _external("http://seaweedfs:8333"),
        BUNDLED.replace("http://seaweedfs:8333", "http://host:0"),
    ],
)
def test_bash_prepares_storage_the_same_way(tmp_path, content):
    env_file = tmp_path / ".env"
    env_file.write_text(content + 'S3_ACCESS_KEY="nemesis"\nS3_SECRET_KEY="k3y"\n')
    script = (
        'export_storage_environment "$1" && printf "%s|%s|%s|%s|%s" "$STORAGE_SEAWEEDFS" "${S3_PROXY_URL-unset}" '
        '"${EGRESS_PROXY_STORAGE_ALLOW-unset}" "${EGRESS_PROXY_STORAGE_PORTS-unset}" ok'
        ' && env | grep -E "^S3_(ACCESS|SECRET)_KEY_" | sort > "$1.keys"'
    )
    result = subprocess.run(
        ["bash", "-c", f'set -euo pipefail; source "{ENV_SECRETS_SH}"; {script}', "bash", str(env_file)],
        capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, check=False,
    )  # fmt: skip

    def python_outcome() -> tuple[str, dict[str, str]] | envfile.EnvFileError:
        try:
            return envfile.storage_environment(env_file, {})
        except envfile.EnvFileError as e:
            return e

    outcome = python_outcome()
    if isinstance(outcome, envfile.EnvFileError):
        assert result.returncode != 0 and str(outcome) in result.stderr
        return
    backend, env = outcome
    assert result.returncode == 0, result.stderr
    expected = [
        "true" if backend == "seaweedfs" else "false",
        env.get("S3_PROXY_URL", "unset"),
        env.get("EGRESS_PROXY_STORAGE_ALLOW", "unset"),
        env.get("EGRESS_PROXY_STORAGE_PORTS", "unset"),
        "ok",
    ]
    assert result.stdout.split("|") == expected
    keys = {k: v for k, v in env.items() if k.startswith(("S3_ACCESS_KEY_", "S3_SECRET_KEY_"))}
    assert (tmp_path / ".env.keys").read_text() == "".join(f"{k}={keys[k]}\n" for k in sorted(keys))


def test_port_placeholders_are_numbers(tmp_path):
    required = {"NEMESIS_PORT": True, "DECOMPILER_CPUS": True, "DECOMPILER_MEMORY": True, "X": True}
    assert envfile.placeholders_for_compose_down(tmp_path / "missing", required, {}) == {
        "NEMESIS_PORT": "0",
        "DECOMPILER_CPUS": "1",
        "DECOMPILER_MEMORY": "1g",
        "X": "unused-by-compose-down",
    }


EXAMPLE_WITH_SECRETS = """\
# A comment with <32_CHAR_RANDOM_STRING>
PLAIN_SETTING="x"
ALPHA_TOKEN="<32_CHAR_RANDOM_STRING>"
  BETA_PASSWORD=<12_CHAR_RANDOM_STRING>
GAMMA_KEY="sk-<20_CHAR_RANDOM_STRING>"
OPTIONAL_SECRET=""
"""


def _added(tmp_path, env_text, skip=(), mode=0o600):
    env = tmp_path / ".env"
    example = tmp_path / "env.example"
    env.write_bytes(env_text)
    env.chmod(mode)
    example.write_text(EXAMPLE_WITH_SECRETS)
    return env, envfile.add_missing_generated_secrets(env, example, skip)


def test_add_missing_generated_secrets_appends_only_the_missing_one(tmp_path, capsys):
    before = b'PLAIN_SETTING="x"\nALPHA_TOKEN="a"\nBETA_PASSWORD=\n# GAMMA_KEY="old"\n'
    env, added = _added(tmp_path, before)
    # BETA_PASSWORD is present (empty): untouched; GAMMA_KEY is only commented out: missing
    assert added == ["GAMMA_KEY"]
    data = env.read_bytes()
    assert data.startswith(before)
    assert re.fullmatch(rb'GAMMA_KEY="sk-[A-Za-z0-9]{20}"\n', data[len(before) :])
    assert env.stat().st_mode & 0o777 == 0o600
    out = capsys.readouterr().out
    assert "GAMMA_KEY" in out and data[len(before) + 13 : len(before) + 33].decode() not in out


def test_add_missing_generated_secrets_each_has_its_length_and_charset(tmp_path):
    env, added = _added(tmp_path, b'PLAIN_SETTING="x"\n')
    assert added == ["ALPHA_TOKEN", "BETA_PASSWORD", "GAMMA_KEY"]
    lines = env.read_text().splitlines()
    assert lines[0] == 'PLAIN_SETTING="x"'
    assert re.fullmatch(r'ALPHA_TOKEN="[A-Za-z0-9]{32}"', lines[1])
    assert re.fullmatch(r"BETA_PASSWORD=[A-Za-z0-9]{12}", lines[2])  # the indent is not copied
    assert re.fullmatch(r'GAMMA_KEY="sk-[A-Za-z0-9]{20}"', lines[3])
    assert "OPTIONAL_SECRET" not in env.read_text() and "RANDOM_STRING" not in env.read_text()


def test_add_missing_generated_secrets_keeps_existing_lines_and_ends_the_last_one(tmp_path):
    before = b'  ALPHA_TOKEN="a"\r\nBETA_PASSWORD=b\n\xff odd line\nPLAIN_SETTING="x"'  # no final newline
    env, added = _added(tmp_path, before)
    assert added == ["GAMMA_KEY"]
    assert env.read_bytes().startswith(before + b"\nGAMMA_KEY=")


def test_add_missing_generated_secrets_leaves_a_complete_file_alone(tmp_path):
    before = b'ALPHA_TOKEN=""\nBETA_PASSWORD="b"\nGAMMA_KEY="g"\n'
    env, added = _added(tmp_path, before, mode=0o644)
    assert added == [] and env.read_bytes() == before
    assert env.stat().st_mode & 0o777 == 0o644  # nothing written: the mode is not touched either


def test_add_missing_generated_secrets_skips_names_set_in_nemesis_toml(tmp_path):
    env, added = _added(tmp_path, b"", skip={"ALPHA_TOKEN", "GAMMA_KEY"})
    assert added == ["BETA_PASSWORD"]
    assert "ALPHA_TOKEN" not in env.read_text() and "GAMMA_KEY" not in env.read_text()


def test_add_missing_generated_secrets_restricts_the_mode(tmp_path):
    env, added = _added(tmp_path, b"", mode=0o644)
    assert added and env.stat().st_mode & 0o777 == 0o600


def test_add_missing_generated_secrets_without_files(tmp_path):
    example = tmp_path / "env.example"
    example.write_text(EXAMPLE_WITH_SECRETS)
    assert envfile.add_missing_generated_secrets(tmp_path / "missing", example) == []
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    assert envfile.add_missing_generated_secrets(env, tmp_path / "nope") == [] and env.read_text() == "A=1\n"


def test_add_missing_generated_secrets_refuses_odd_lengths(tmp_path):
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    example = tmp_path / "env.example"
    example.write_text('NEW_SECRET="<4_CHAR_RANDOM_STRING>"\n')
    with pytest.raises(envfile.EnvFileError, match="8 to 256"):
        envfile.add_missing_generated_secrets(env, example)
    assert env.read_text() == "A=1\n"


def test_the_repo_env_example_secrets_are_all_addable(tmp_path):
    """Every generated secret of env.example (the agents sidecar's app token among them) is added to an empty .env,
    and no optional secret is."""
    from nemesis_cli.ctl import registry

    env = tmp_path / ".env"
    env.write_text("")
    added = envfile.add_missing_generated_secrets(env, REPO / "env.example")
    assert "AGENTS_APP_API_TOKEN" in added
    assert not set(added) & set(registry.OPTIONAL_SECRETS)
    assert set(added) <= set(registry.SECRETS)


@needs_bash
def test_bash_adds_missing_generated_secrets_the_same_way(tmp_path):
    env = tmp_path / ".env"
    before = 'PLAIN_SETTING="x"\nALPHA_TOKEN="a"\nBETA_PASSWORD=\nOTHER="no newline"'
    env.write_text(before)
    env.chmod(0o644)
    example = tmp_path / "env.example"
    example.write_text(EXAMPLE_WITH_SECRETS)
    out = bash('add_missing_generated_secrets "$1" "$2"', str(env), str(example))
    assert out.splitlines() == ["Added a generated GAMMA_KEY to .env (it was missing)."]
    text = env.read_text()
    assert text.startswith(before + "\n")
    assert re.fullmatch(r'GAMMA_KEY="sk-[A-Za-z0-9]{20}"\n', text[len(before) + 1 :])
    assert env.stat().st_mode & 0o777 == 0o600
    assert bash('add_missing_generated_secrets "$1" "$2"', str(env), str(example)) == ""
