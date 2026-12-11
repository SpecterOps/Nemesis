"""Tests for HTTPS certificate verification defaults and the --ignore-cert-errors / env var opt-out."""

import ssl
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import UUID

import httpx
import pytest
from click.testing import CliRunner
from nemesis_cli.config import Config
from nemesis_cli.main import IGNORE_CERT_ERRORS_ENVVAR, apply_ignore_cert_errors, cli
from nemesis_cli.monitor import NewFileHandler, monitor_main
from nemesis_cli.submit import submit_files, upload_file, validate_auth
from nemesis_cli.tls_trust import httpx_verify

CLI_DIR = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = CLI_DIR / "nemesis_cli" / "examples"


@pytest.fixture(autouse=True)
def _clear_envvar(monkeypatch):
    monkeypatch.delenv(IGNORE_CERT_ERRORS_ENVVAR, raising=False)


def _ok_response(status: int = 200) -> MagicMock:
    response = MagicMock()
    response.status_code = status
    response.raise_for_status.return_value = None
    return response


def _connector_config(validate: bool = True) -> Config:
    return Config(
        validate_https_certs=validate,
        nemesis={"url": "https://nemesis.local:7443", "credential": {"token": "nem_test"}},
    )


# --- submit.py ---


def _auth_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestValidateAuth:
    def test_ok(self):
        with _auth_client(lambda request: httpx.Response(200)) as client:
            assert validate_auth(client, "nemesis:7443", "nem_token") is True

    @patch("nemesis_cli.submit.logger")
    def test_certificate_error_fails_and_suggests_opt_out(self, mock_logger):
        def handler(request):
            try:
                raise ssl.SSLCertVerificationError("certificate verify failed: self-signed certificate")
            except ssl.SSLError as exc:
                raise httpx.ConnectError("[SSL] handshake failed") from exc

        with _auth_client(handler) as client:
            assert validate_auth(client, "nemesis:7443", "nem_token") is False
        # One line saying what failed and how to fix it, no traceback
        mock_logger.exception.assert_not_called()
        message = mock_logger.error.call_args.args[0]
        assert "certificate verification failed for nemesis:7443" in message
        assert "--ca-file" in message and "-k" in message and "--ignore-cert-errors" in message
        assert IGNORE_CERT_ERRORS_ENVVAR in message

    @patch("nemesis_cli.submit.logger")
    def test_connection_error_still_handled(self, mock_logger):
        def handler(request):
            raise httpx.ConnectError("refused")

        with _auth_client(handler) as client:
            assert validate_auth(client, "nemesis:7443", None) is False
        mock_logger.exception.assert_not_called()
        message = mock_logger.error.call_args.args[0]
        assert "Could not connect to Nemesis at nemesis:7443" in message and "refused" in message
        assert "certificate" not in message


class TestClientVerification:
    def test_submit_verifies_by_default(self):
        assert isinstance(httpx_verify(True), ssl.SSLContext)

    def test_upload_does_not_override_client_verification(self, tmp_path):
        target = tmp_path / "file.txt"
        target.write_text("data")
        client = MagicMock()
        client.post.return_value = httpx.Response(200, request=httpx.Request("POST", "https://nemesis:7443/api/files"))

        success, error, size = upload_file(
            target, "nemesis:7443", client, None, UUID("6d4f2c1e-8b3a-4f5d-9e7c-1a2b3c4d5e6f")
        )

        assert (success, error, size) == (True, None, 4)
        assert "verify" not in client.post.call_args.kwargs


class TestSubmitFilesVerification:
    @pytest.mark.parametrize("verify_ssl", [True, False])
    def test_setting_reaches_client(self, tmp_path, verify_ssl):
        target = tmp_path / "file.txt"
        target.write_text("data")
        with (
            patch("nemesis_cli.submit.check_access", return_value=UUID("6d4f2c1e-8b3a-4f5d-9e7c-1a2b3c4d5e6f")),
            patch("nemesis_cli.submit.create_http_client") as mock_client,
            patch("nemesis_cli.submit.upload_file", return_value=(True, None, 4)),
        ):
            assert submit_files([target], verify_ssl=verify_ssl) is True

        verify = mock_client.call_args.kwargs["verify"]
        if verify_ssl:
            assert isinstance(verify, ssl.SSLContext)
            assert verify.verify_mode == ssl.CERT_REQUIRED
        else:
            assert verify is False

    @pytest.mark.parametrize(("verify_ssl", "warned"), [(False, True), (True, False)])
    def test_warns_only_when_verification_disabled(self, tmp_path, verify_ssl, warned):
        target = tmp_path / "file.txt"
        target.write_text("data")
        with (
            patch("nemesis_cli.submit.check_access", return_value=None),
            patch("nemesis_cli.submit.logger") as mock_logger,
        ):
            assert submit_files([target], verify_ssl=verify_ssl) is False
        warnings = [c.args[0] for c in mock_logger.warning.call_args_list]
        assert any("certificate verification is disabled" in w for w in warnings) is warned

    def test_auth_failure_stops_before_upload(self, tmp_path):
        target = tmp_path / "file.txt"
        target.write_text("data")
        with (
            patch("nemesis_cli.submit.check_access", return_value=None),
            patch("nemesis_cli.submit.upload_file") as mock_upload,
        ):
            assert submit_files([target]) is False
        mock_upload.assert_not_called()


# --- monitor.py ---


class TestMonitorVerification:
    def test_handler_defaults_to_verifying(self):
        handler = NewFileHandler("h:1", "nem_token", "proj", "agent", MagicMock())
        assert handler.verify_ssl is True

    @patch("nemesis_cli.monitor.submit_files")
    def test_handler_passes_setting_to_submit(self, mock_submit):
        handler = NewFileHandler("h:1", "nem_token", "proj", "agent", MagicMock(), verify_ssl=False)
        handler.submit_path(Path("/tmp/new.txt"))
        assert mock_submit.call_args.kwargs["verify_ssl"] is False

    @patch("nemesis_cli.monitor.preflight_access", return_value=UUID("6d4f2c1e-8b3a-4f5d-9e7c-1a2b3c4d5e6f"))
    @patch("nemesis_cli.monitor.Observer")
    @patch("nemesis_cli.monitor.time.sleep", side_effect=KeyboardInterrupt)
    @patch("nemesis_cli.monitor.submit_files", return_value=True)
    def test_monitor_main_passes_setting_to_initial_submit_and_handler(
        self, mock_submit, _mock_sleep, mock_observer, _preflight, tmp_path
    ):
        monitor_main(str(tmp_path), False, "h:1", "nem_token", "proj", "agent", False, 1, False, verify_ssl=False)

        assert mock_submit.call_args.kwargs["verify_ssl"] is False
        handler = mock_observer.return_value.schedule.call_args.args[0]
        assert handler.verify_ssl is False


# --- CLI options and environment variable ---


class TestSubmitAndMonitorOptions:
    @patch("nemesis_cli.main.submit_main")
    def test_submit_verifies_by_default(self, mock_submit_main, tmp_path):
        result = CliRunner().invoke(cli, ["submit", str(tmp_path), "--project", "p"])
        assert result.exit_code == 0, result.output
        assert mock_submit_main.call_args.kwargs["verify_ssl"] is True

    @patch("nemesis_cli.main.submit_main")
    def test_submit_flag_disables_verification(self, mock_submit_main, tmp_path):
        result = CliRunner().invoke(cli, ["submit", str(tmp_path), "--project", "p", "--ignore-cert-errors"])
        assert result.exit_code == 0, result.output
        assert mock_submit_main.call_args.kwargs["verify_ssl"] is False

    @pytest.mark.parametrize("value", ["1", "true", "yes"])
    @patch("nemesis_cli.main.submit_main")
    def test_submit_envvar_disables_verification(self, mock_submit_main, value, tmp_path):
        result = CliRunner().invoke(
            cli, ["submit", str(tmp_path), "--project", "p"], env={IGNORE_CERT_ERRORS_ENVVAR: value}
        )
        assert result.exit_code == 0, result.output
        assert mock_submit_main.call_args.kwargs["verify_ssl"] is False

    @pytest.mark.parametrize("value", ["0", "false", "no"])
    @patch("nemesis_cli.main.submit_main")
    def test_submit_falsey_envvar_keeps_verification(self, mock_submit_main, value, tmp_path):
        result = CliRunner().invoke(
            cli, ["submit", str(tmp_path), "--project", "p"], env={IGNORE_CERT_ERRORS_ENVVAR: value}
        )
        assert result.exit_code == 0, result.output
        assert mock_submit_main.call_args.kwargs["verify_ssl"] is True

    @patch("nemesis_cli.main.submit_main")
    def test_submit_invalid_envvar_is_rejected(self, mock_submit_main, tmp_path):
        result = CliRunner().invoke(
            cli, ["submit", str(tmp_path), "--project", "p"], env={IGNORE_CERT_ERRORS_ENVVAR: "maybe"}
        )
        assert result.exit_code != 0
        mock_submit_main.assert_not_called()

    @patch("nemesis_cli.main.submit_main")
    def test_submit_short_flag_disables_verification(self, mock_submit_main, tmp_path):
        result = CliRunner().invoke(cli, ["submit", str(tmp_path), "--project", "p", "-k"])
        assert result.exit_code == 0, result.output
        assert mock_submit_main.call_args.kwargs["verify_ssl"] is False

    @patch("nemesis_cli.main.monitor_main")
    def test_monitor_short_flag_disables_verification(self, mock_monitor_main, tmp_path):
        result = CliRunner().invoke(cli, ["monitor", str(tmp_path), "--project", "p", "-k"])
        assert result.exit_code == 0, result.output
        assert mock_monitor_main.call_args.kwargs["verify_ssl"] is False

    @pytest.mark.parametrize("command", ["connect-mythic", "connect-outflank", "connect-cobaltstrike"])
    def test_connectors_accept_short_flag(self, command):
        result = CliRunner().invoke(cli, [command, "--help"])
        assert result.exit_code == 0, result.output
        assert "-k, --ignore-cert-errors" in result.output

    @patch("nemesis_cli.main.monitor_main")
    def test_monitor_verifies_by_default(self, mock_monitor_main, tmp_path):
        result = CliRunner().invoke(cli, ["monitor", str(tmp_path), "--project", "p"])
        assert result.exit_code == 0, result.output
        assert mock_monitor_main.call_args.kwargs["verify_ssl"] is True

    @patch("nemesis_cli.main.monitor_main")
    def test_monitor_flag_disables_verification(self, mock_monitor_main, tmp_path):
        result = CliRunner().invoke(cli, ["monitor", str(tmp_path), "--project", "p", "--ignore-cert-errors"])
        assert result.exit_code == 0, result.output
        assert mock_monitor_main.call_args.kwargs["verify_ssl"] is False

    def test_help_documents_flag_and_envvar(self):
        result = CliRunner().invoke(cli, ["submit", "--help"])
        assert "-k, --ignore-cert-errors" in result.output
        assert IGNORE_CERT_ERRORS_ENVVAR in result.output


class TestConnectorOptions:
    def test_apply_leaves_config_alone_without_flag(self):
        assert apply_ignore_cert_errors(_connector_config(True), False).validate_https_certs is True

    def test_apply_disables_verification_with_flag(self):
        assert apply_ignore_cert_errors(_connector_config(True), True).validate_https_certs is False

    def test_apply_never_reenables_verification(self):
        assert apply_ignore_cert_errors(_connector_config(False), False).validate_https_certs is False

    @pytest.mark.parametrize(
        ("command", "runner"),
        [("connect-outflank", "run_outflank_connector"), ("connect-cobaltstrike", "run_cobaltstrike_connector")],
    )
    @pytest.mark.parametrize(
        ("args", "env", "expected"),
        [
            ([], {}, True),
            (["--ignore-cert-errors"], {}, False),
            ([], {IGNORE_CERT_ERRORS_ENVVAR: "1"}, False),
        ],
    )
    def test_connector_flag_and_envvar(self, command, runner, args, env, expected, tmp_path):
        config_path = tmp_path / "connector.yaml"
        config_path.write_text("{}")
        with (
            patch("nemesis_cli.main.load_config", return_value=_connector_config(True)),
            patch(f"nemesis_cli.main.{runner}", new=MagicMock()) as mock_run,
            patch("nemesis_cli.main.asyncio.run"),
        ):
            result = CliRunner().invoke(cli, [command, "--config", str(config_path), *args], env=env)

        assert result.exit_code == 0, result.output
        assert mock_run.call_args.args[0].validate_https_certs is expected

    @pytest.mark.parametrize(
        ("args", "env", "expected"),
        [
            ([], {}, False),
            (["--ignore-cert-errors"], {}, True),
            ([], {IGNORE_CERT_ERRORS_ENVVAR: "true"}, True),
        ],
    )
    def test_mythic_flag_and_envvar(self, args, env, expected, tmp_path):
        config_path = tmp_path / "settings.yaml"
        config_path.write_text("{}")
        with (
            patch("nemesis_cli.main.start", new=MagicMock()) as mock_start,
            patch("nemesis_cli.main.asyncio.run"),
        ):
            result = CliRunner().invoke(cli, ["connect-mythic", "--config", str(config_path), *args], env=env)

        assert result.exit_code == 0, result.output
        assert mock_start.call_args.kwargs["ignore_cert_errors"] is expected


class TestMythicStart:
    @pytest.mark.asyncio
    async def test_ignore_cert_errors_overrides_config_without_mutating_cache(self):
        from nemesis_cli.mythic_connector.config import get_settings
        from nemesis_cli.mythic_connector.mythic_connector import start

        config_path = str(EXAMPLES_DIR / "settings_mythic.yaml")
        get_settings.cache_clear()
        assert get_settings(config_path).networking.validate_https_certs is True

        with patch("nemesis_cli.mythic_connector.sync.SyncService") as mock_service:
            mock_service.return_value.run = MagicMock(side_effect=lambda **_: _noop())
            await start(config_path, debug=False, ignore_cert_errors=True)

        assert mock_service.call_args.args[0].networking.validate_https_certs is False
        assert get_settings(config_path).networking.validate_https_certs is True
        get_settings.cache_clear()

    @pytest.mark.asyncio
    async def test_config_setting_kept_without_flag(self):
        from nemesis_cli.mythic_connector.config import get_settings
        from nemesis_cli.mythic_connector.mythic_connector import start

        config_path = str(EXAMPLES_DIR / "settings_mythic.yaml")
        get_settings.cache_clear()
        with patch("nemesis_cli.mythic_connector.sync.SyncService") as mock_service:
            mock_service.return_value.run = MagicMock(side_effect=lambda **_: _noop())
            await start(config_path, debug=False)

        assert mock_service.call_args.args[0].networking.validate_https_certs is True
        get_settings.cache_clear()


async def _noop():
    return None


# --- shipped example configs ---


@pytest.mark.parametrize("name", ["settings_cobaltstrike.yaml", "settings_outflank.yaml"])
def test_shipped_connector_configs_verify_certs(name):
    import yaml

    assert yaml.safe_load((EXAMPLES_DIR / name).read_text())["validate_https_certs"] is True


def test_shipped_mythic_config_verifies_certs():
    import yaml

    assert (
        yaml.safe_load((EXAMPLES_DIR / "settings_mythic.yaml").read_text())["networking"]["validate_https_certs"]
        is True
    )
