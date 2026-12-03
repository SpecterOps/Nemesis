"""document-conversion's settings (document_conversion/settings.py)."""

import pytest
from common.env_hints import service_env_hints
from common.settings import SettingsError, load_settings
from document_conversion.settings import Settings, TikaSettings


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in ("MAX_PARALLEL_WORKFLOWS", "TIKA_CONFIG", "TIKA_OCR_LANGUAGES", "TIKA_CLASSPATH"):
        monkeypatch.delenv(name, raising=False)


def test_defaults():
    s = load_settings(Settings)
    # 5, like file-enrichment's, but set separately (each container has its own MAX_PARALLEL_WORKFLOWS)
    assert (s.max_parallel_workflows, s.max_workflow_execution_time) == (5, 300)
    assert (s.tika_config, s.tika_ocr_languages, s.tika_classpath) == ("/tika-config.json", "eng", "/opt/tika/lib/*")


def test_its_own_parallel_workflows(monkeypatch):
    monkeypatch.setenv("MAX_PARALLEL_WORKFLOWS", "3")
    assert load_settings(Settings).max_parallel_workflows == 3


def test_tika_settings_are_read_per_call(monkeypatch):
    monkeypatch.setenv("TIKA_OCR_LANGUAGES", "eng deu")
    assert load_settings(TikaSettings).tika_ocr_languages == "eng deu"


def test_a_bad_value_names_its_variable(monkeypatch):
    monkeypatch.setenv("MAX_PARALLEL_WORKFLOWS", "many")
    with pytest.raises(SettingsError, match="MAX_PARALLEL_WORKFLOWS='many'"):
        load_settings(Settings)


def test_mistyped_names():
    assert service_env_hints(Settings, {"TIKA_OCR_LANGUAGE": "eng"}) == [
        "TIKA_OCR_LANGUAGE is not read: did you mean TIKA_OCR_LANGUAGES?"
    ]
