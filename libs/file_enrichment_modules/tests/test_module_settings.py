"""The enrichment modules' settings (file_enrichment_modules/settings.py)."""

import pytest
from common.settings import SettingsError, env_names, load_settings
from file_enrichment_modules import settings as s


def test_defaults_match_the_previous_values(monkeypatch):
    for name in env_names(s.ModuleSettings):
        monkeypatch.delenv(name, raising=False)
    m = load_settings(s.ModuleSettings)
    assert (m.enable_pii_detection, m.pii_detection_threshold, m.pii_chunk_chars) == (False, 0.7, 100_000)
    assert (m.isolated_parser_workers, m.isolated_parser_max_calls) == (3, 200)
    assert m.isolated_parser_max_memory_bytes == 4 * 1024**3 and m.isolated_parser_max_idle_rss_bytes == 512 * 1024**2
    assert (m.lsass_dump_max_file_size, m.lsass_parse_timeout_seconds) == (100 * 1024**2, 150)
    assert (m.certificate_max_kdf_iterations, m.certificate_max_scrypt_work) == (1_000_000, 2**20)
    assert (m.office_parse_timeout_seconds, m.registry_parse_timeout_seconds, m.pdf_parse_timeout_seconds) == (
        120,
        40,
        60,
    )
    assert (m.yara_rules_folder_path, m.yara_max_matches_per_pattern, m.pydecipher_timeout_seconds) == (
        "/yara_rules/",
        10_000,
        300,
    )


def test_module_settings_covers_every_section():
    sections = [s.PiiSettings, s.IsolationSettings, s.LsassSettings, s.CertificateSettings, s.OfficeSettings,
                s.RegistrySettings, s.PdfSettings, s.YaraSettings, s.PeSettings]  # fmt: skip
    assert env_names(s.ModuleSettings) == set().union(*(env_names(section) for section in sections))
    assert "ENABLE_PII_DETECTION" in env_names(s.ModuleSettings)


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("ENABLE_PII_DETECTION", "maybe", "ENABLE_PII_DETECTION='maybe'"),
        ("PII_DETECTION_THRESHOLD", "1.5", "PII_DETECTION_THRESHOLD='1.5': Input should be less than or equal to 1"),
        ("LSASS_PARSE_TIMEOUT_SECONDS", "0", "LSASS_PARSE_TIMEOUT_SECONDS='0': Input should be greater than 0"),
        ("YARA_MAX_MATCHES_PER_PATTERN", "lots", "YARA_MAX_MATCHES_PER_PATTERN='lots'"),
    ],
)
def test_a_bad_value_names_its_variable(monkeypatch, name, value, message):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError) as info:
        load_settings(s.ModuleSettings)
    assert message in str(info.value)


def test_isolation_limits_are_read_when_a_pool_is_created(monkeypatch):
    from file_enrichment_modules import isolation

    monkeypatch.setenv("ISOLATED_PARSER_WORKERS", "5")
    assert isolation._settings_from_env()["size"] == 5
    monkeypatch.setenv("ISOLATED_PARSER_WORKERS", "2")
    assert isolation._settings_from_env()["size"] == 2
