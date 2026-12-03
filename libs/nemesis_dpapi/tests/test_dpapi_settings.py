"""nemesis_dpapi's settings (nemesis_dpapi/settings.py)."""

import pytest
from common.settings import SettingsError, load_settings
from nemesis_dpapi.settings import DpapiSettings


def test_defaults(monkeypatch):
    for name in ("DPAPI_DECRYPT_WORKERS", "DPAPI_DECRYPT_TIMEOUT_SECONDS", "DPAPI_MAX_MASTERKEY_ITERATIONS"):
        monkeypatch.delenv(name, raising=False)
    d = load_settings(DpapiSettings)
    assert (d.dpapi_decrypt_workers, d.dpapi_decrypt_timeout_seconds, d.dpapi_max_masterkey_iterations) == (
        2,
        60,
        100_000,
    )


@pytest.mark.parametrize("value", ["0", "-1", "two"])
def test_bad_workers(monkeypatch, value):
    monkeypatch.setenv("DPAPI_DECRYPT_WORKERS", value)
    with pytest.raises(SettingsError, match="DPAPI_DECRYPT_WORKERS="):
        load_settings(DpapiSettings)
