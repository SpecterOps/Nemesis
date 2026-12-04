"""The egress proxy's rendered vey-proxy configuration (infra/egress-proxy/entrypoint.sh, EGRESS_PROXY_RENDER_ONLY):
the storage role (an external S3 store) has its own listener that may reach private addresses, only for its exact
hosts and ports; every other role keeps the shared listener and the full block list."""

import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[3]
ENTRYPOINT = REPO / "infra/egress-proxy/entrypoint.sh"


# Homebrew's OpenSSL 3 (keg-only, so not on the PATH), where macOS's own openssl (LibreSSL) can't make $6$ hashes
HOMEBREW_OPENSSL_DIRS = ("/opt/homebrew/opt/openssl@3/bin", "/usr/local/opt/openssl@3/bin")


def _sha512_crypt(openssl: str | None) -> bool:
    """Whether OPENSSL can make the entrypoint's password hashes (`openssl passwd -6`): OpenSSL can (the proxy's image),
    macOS's LibreSSL can't."""
    if openssl is None or not Path(openssl).is_file():
        return False
    result = subprocess.run([openssl, "passwd", "-6", "-salt", "x", "y"], capture_output=True, text=True, check=False)
    return result.returncode == 0 and result.stdout.startswith("$6$")


def _path() -> str:
    """PATH for the entrypoint: the system bash (3.2 on macOS, 5 on Linux: the script supports both) and an openssl
    that makes SHA-512 crypt hashes: the system's, else Homebrew's OpenSSL 3, else (as a last resort) a stand-in, since
    the hashes aren't what these tests check."""
    if _sha512_crypt(shutil.which("openssl", path="/usr/bin:/bin")):
        return "/usr/bin:/bin"
    for directory in HOMEBREW_OPENSSL_DIRS:
        if _sha512_crypt(f"{directory}/openssl"):
            return f"{directory}:/usr/bin:/bin"
    stub = Path(tempfile.mkdtemp()) / "openssl"
    stub.write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  rand) echo 0123456789abcdef ;;\n"
        "  passwd) echo '$6$0123456789abcdef$stubhashstubhashstubhash' ;;\n"
        "  *) exit 1 ;;\n"
        "esac\n"
    )
    stub.chmod(0o755)
    return f"{stub.parent}:/usr/bin:/bin"


PATH = _path()

pytestmark = pytest.mark.skipif(
    not ENTRYPOINT.is_file() or shutil.which("bash") is None, reason="bash or the entrypoint unavailable"
)
PRIVATE = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}
NEVER = {"127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "::1/128", "fe80::/10"}


def render(**env: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(ENTRYPOINT)],
        env={"PATH": PATH, "EGRESS_PROXY_RENDER_ONLY": "true", "EGRESS_PROXY_LLM_PASSWORD": "l", **env},
        capture_output=True,
        text=True,
        check=False,  # callers check the return code; some expect a failure
    )


def config(**env: str) -> dict:
    result = render(**env)
    assert result.returncode == 0, result.stderr
    return yaml.safe_load(result.stdout)


def by_name(items: list[dict]) -> dict[str, dict]:
    return {item["name"]: item for item in items}


STORAGE = {
    "EGRESS_PROXY_STORAGE_PASSWORD": "s",
    "EGRESS_PROXY_STORAGE_ALLOW": "minio.corp.example, 10.0.0.5",
    "EGRESS_PROXY_STORAGE_PORTS": "9000",
}


@pytest.mark.parametrize(
    "env",
    [{}, {"EGRESS_PROXY_STORAGE_PASSWORD": "s"}, {"EGRESS_PROXY_STORAGE_ALLOW": "minio.corp.example"}],
    ids=["neither", "no-allowlist", "no-password"],
)
def test_no_storage_role_without_a_password_and_an_allowlist(env):
    cfg = config(**env)
    assert list(by_name(cfg["server"])) == ["http"]
    assert list(by_name(cfg["user_group"])) == ["roles"]
    assert list(by_name(cfg["escaper"])) == ["direct"]


def test_the_storage_role_has_its_own_listener_and_escaper():
    cfg = config(**STORAGE)
    servers, groups, escapers = by_name(cfg["server"]), by_name(cfg["user_group"]), by_name(cfg["escaper"])
    assert servers["http"] == {**servers["http"], "listen": "0.0.0.0:3128", "escaper": "direct", "user_group": "roles"}
    assert servers["storage"] == {
        **servers["storage"], "listen": "0.0.0.0:3129", "escaper": "storage_direct", "user_group": "storage",
    }  # fmt: skip
    # The storage user exists only on its own listener, and the other roles only on theirs
    assert [u["name"] for u in groups["storage"]["static_users"]] == ["storage"]
    assert "storage" not in [u["name"] for u in groups["roles"]["static_users"]]
    (user,) = groups["storage"]["static_users"]
    assert user["dst_port_filter"] == [9000]
    hosts = user["dst_host_filter_set"]
    assert hosts["exact_match"]["permit"] == ["minio.corp.example"]
    assert hosts["subnet_match"]["permit"] == ["10.0.0.5/32"]
    assert "permit" not in hosts["suffix_match"]
    # Private (LAN) addresses: allowed for the storage role only; loopback, metadata and multicast never
    storage_forbid = set(escapers["storage_direct"]["egress_network_filter"]["forbid"])
    direct_forbid = set(escapers["direct"]["egress_network_filter"]["forbid"])
    assert NEVER <= storage_forbid and not PRIVATE & storage_forbid
    assert NEVER | PRIVATE <= direct_forbid


def test_the_storage_ports_default_to_https():
    cfg = config(**{k: v for k, v in STORAGE.items() if k != "EGRESS_PROXY_STORAGE_PORTS"})
    (user,) = by_name(cfg["user_group"])["storage"]["static_users"]
    assert user["dst_port_filter"] == [443]


@pytest.mark.parametrize(
    ("allow", "message"),
    [
        ("*", "exact host names or IPv4 addresses only"),
        ("*.amazonaws.com", "exact host names or IPv4 addresses only"),
        ("~^s3\\.example$", "exact host names or IPv4 addresses only"),
        ("10.0.0.256", "invalid IPv4 address"),
        ("bad/host", "exact host names or IPv4 addresses only"),
    ],
)
def test_the_storage_allowlist_takes_no_wildcards(allow, message):
    result = render(**{**STORAGE, "EGRESS_PROXY_STORAGE_ALLOW": allow})
    assert result.returncode != 0 and message in result.stderr


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"EGRESS_PROXY_STORAGE_PORTS": "http"}, "invalid port in EGRESS_PROXY_STORAGE_PORTS"),
        ({"EGRESS_PROXY_STORAGE_PORT": "3128"}, "must differ from EGRESS_PROXY_PORT"),
    ],
)
def test_bad_storage_ports_are_refused(env, message):
    result = render(**{**STORAGE, **env})
    assert result.returncode != 0 and message in result.stderr


def test_a_bad_shared_port_list_is_refused():
    result = render(EGRESS_PROXY_ALLOWED_PORTS="443,web")
    assert result.returncode != 0 and "invalid port in EGRESS_PROXY_ALLOWED_PORTS: web" in result.stderr


def test_the_sso_role_reaches_only_its_allowlist():
    """The web API's role for the single sign-on provider: on the shared listener, with nothing allowed by default."""
    cfg = config(EGRESS_PROXY_SSO_PASSWORD="o", EGRESS_PROXY_SSO_ALLOW="login.example.com, *.idp.example")
    users = by_name(by_name(cfg["user_group"])["roles"]["static_users"])
    hosts = users["sso"]["dst_host_filter_set"]
    assert hosts["exact_match"] == {"default": "forbid", "permit": ["login.example.com"]}
    assert hosts["suffix_match"] == {"default": "forbid", "permit": ["idp.example"]}
    assert users["sso"]["dst_port_filter"] == users["llm"]["dst_port_filter"]
    # No listener or escaper of its own: private addresses stay refused
    assert list(by_name(cfg["server"])) == ["http"] and list(by_name(cfg["escaper"])) == ["direct"]

    closed = by_name(by_name(config(EGRESS_PROXY_SSO_PASSWORD="o")["user_group"])["roles"]["static_users"])["sso"]
    assert closed["dst_host_filter_set"]["exact_match"] == {"default": "forbid"}
    assert closed["dst_host_filter_set"]["suffix_match"] == {"default": "forbid"}


def test_no_sso_role_without_a_password():
    result = render(EGRESS_PROXY_SSO_ALLOW="login.example.com")
    assert result.returncode == 0, result.stderr
    users = by_name(yaml.safe_load(result.stdout)["user_group"])["roles"]["static_users"]
    assert "sso" not in [u["name"] for u in users]
    assert "the sso role has no user" in result.stderr


def test_the_connectors_role_reaches_only_its_allowlist():
    """The role of the web API's and the chatbot's requests to connectors: on the shared listener, with nothing
    allowed by default."""
    cfg = config(EGRESS_PROXY_CONNECTORS_PASSWORD="c", EGRESS_PROXY_CONNECTORS_ALLOW="mcp.example.com, *.auth.example")
    users = by_name(by_name(cfg["user_group"])["roles"]["static_users"])
    hosts = users["connectors"]["dst_host_filter_set"]
    assert hosts["exact_match"] == {"default": "forbid", "permit": ["mcp.example.com"]}
    assert hosts["suffix_match"] == {"default": "forbid", "permit": ["auth.example"]}
    assert users["connectors"]["dst_port_filter"] == users["llm"]["dst_port_filter"]
    # No listener or escaper of its own: private addresses stay refused
    assert list(by_name(cfg["server"])) == ["http"] and list(by_name(cfg["escaper"])) == ["direct"]

    closed = by_name(by_name(config(EGRESS_PROXY_CONNECTORS_PASSWORD="c")["user_group"])["roles"]["static_users"])
    assert closed["connectors"]["dst_host_filter_set"]["exact_match"] == {"default": "forbid"}
    assert closed["connectors"]["dst_host_filter_set"]["suffix_match"] == {"default": "forbid"}


def test_no_connectors_role_without_a_password():
    result = render(EGRESS_PROXY_CONNECTORS_ALLOW="mcp.example.com")
    assert result.returncode == 0, result.stderr
    users = by_name(yaml.safe_load(result.stdout)["user_group"])["roles"]["static_users"]
    assert "connectors" not in [u["name"] for u in users]
    assert "the connectors role has no user" in result.stderr


def test_the_other_roles_are_unchanged():
    cfg = config(EGRESS_PROXY_LLM_ALLOW="*.openai.com", EGRESS_PROXY_ALLOWED_PORTS="443")
    (llm,) = by_name(cfg["user_group"])["roles"]["static_users"]
    assert llm["dst_port_filter"] == [443]
    assert llm["dst_host_filter_set"]["suffix_match"]["permit"] == ["openai.com"]


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker unavailable")
def test_vey_proxy_accepts_the_rendered_configuration(tmp_path):
    """vey-proxy itself parses the configuration (when its image is present: no pull in tests)."""
    image = "ghcr.io/vey-oss/vey-proxy:1.15.2-debian"
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False).returncode != 0:
        pytest.skip(f"{image} not pulled")
    (tmp_path / "main.yaml").write_text(render(**STORAGE).stdout)
    (tmp_path / "main.yaml").chmod(0o644)
    tmp_path.chmod(0o755)
    result = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{tmp_path}:/conf:ro", "--entrypoint", "vey-proxy", image,
         "-t", "-c", "/conf/main.yaml"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
