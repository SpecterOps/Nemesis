"""Tika 4 JSON config handling (no JVM needed)."""

import json
import os
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

with patch("common.storage.StorageS3", MagicMock()):
    from document_conversion.activities import extract_text

REPO = Path(__file__).resolve().parents[3]
CONFIGS = ["tika-config.json", "tika-config-tesseract.json"]


def _strip_comments(text: str) -> str:
    return re.sub(r"^\s*//.*$", "", text, flags=re.MULTILINE)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, "eng"),
        ("", "eng"),
        ("eng", "eng"),
        ("eng chi_sim chi-tra jpn", "eng+chi_sim+chi_tra+jpn"),
        ("eng+deu", "eng+deu"),
        ("  eng   spa ", "eng+spa"),
        ("script/Latin", "script/Latin"),
    ],
)
def test_ocr_languages_from_env(monkeypatch, raw, expected):
    if raw is None:
        monkeypatch.delenv("TIKA_OCR_LANGUAGES", raising=False)
    else:
        monkeypatch.setenv("TIKA_OCR_LANGUAGES", raw)
    assert extract_text.ocr_languages_from_env() == expected


@pytest.mark.parametrize("raw", ['eng", "skipOcr": true, "x": "', "eng;rm", "eng\\"])
def test_ocr_languages_reject_json_breaking_values(monkeypatch, raw):
    monkeypatch.setenv("TIKA_OCR_LANGUAGES", raw)
    with pytest.raises(ValueError, match="invalid language"):
        extract_text.ocr_languages_from_env()


def test_render_sets_the_ocr_language():
    text = (REPO / "infra/tika/tika-config-tesseract.json").read_text()
    rendered = json.loads(_strip_comments(extract_text.render_tika_config(text, "eng+deu")))
    assert rendered["text-recognizers"][0]["tesseract-ocr-parser"]["language"] == "eng+deu"


def test_render_leaves_the_no_ocr_config_alone():
    text = (REPO / "infra/tika/tika-config.json").read_text()
    assert extract_text.render_tika_config(text, "eng+deu") == text


@pytest.mark.parametrize("name", CONFIGS)
def test_configs_are_valid_tika4_json(name):
    config = json.loads(_strip_comments((REPO / "infra/tika" / name).read_text()))
    parsers = [next(iter(p)) for p in config["parsers"]]
    # Tika 4.2 refuses OCR engines under "parsers"
    assert "tesseract-ocr-parser" not in parsers
    pdf = next(p["pdf-parser"] for p in config["parsers"] if "pdf-parser" in p)
    assert pdf["pages"]["text"] in {"extract", "auto", "ocr", "extract_and_ocr", "none"}


def test_default_config_has_ocr_off_and_tesseract_config_has_it_on():
    plain = json.loads(_strip_comments((REPO / "infra/tika/tika-config.json").read_text()))
    ocr = json.loads(_strip_comments((REPO / "infra/tika/tika-config-tesseract.json").read_text()))
    assert plain["text-recognizers"] == []
    assert "tesseract-ocr-parser" in ocr["text-recognizers"][0]


@pytest.mark.parametrize("name", CONFIGS)
def test_helm_copy_matches_compose(name):
    assert (REPO / "k8s/helm/nemesis/files" / name).read_text() == (REPO / "infra/tika" / name).read_text()


def test_init_tika_loads_the_configured_file(tmp_path, monkeypatch):
    config = tmp_path / "tika.json"
    config.write_text((REPO / "infra/tika/tika-config-tesseract.json").read_text())
    monkeypatch.setenv("TIKA_CONFIG", str(config))
    monkeypatch.setenv("TIKA_OCR_LANGUAGES", "eng spa")
    (tmp_path / "spa.traineddata").write_bytes(b"")
    monkeypatch.setattr(extract_text, "OCR_LANGUAGES_DIR", tmp_path)
    monkeypatch.setattr(extract_text, "TIKA_SCRATCH_DIR", tmp_path)
    monkeypatch.delenv("TESSDATA_PREFIX", raising=False)
    seen = {}

    def set_config(path):
        seen["config"] = Path(str(path)).read_text()
        seen["path"] = str(path)

    fake_java = MagicMock()
    config = fake_java.ForkConfig.return_value
    config.setUserConfigPath.side_effect = set_config
    fake_java.Paths.get.side_effect = lambda p: p
    monkeypatch.setattr(extract_text, "java", fake_java)
    monkeypatch.setattr(extract_text, "init_jvm", lambda: None)

    extract_text.init_tika()
    assert '"language": "eng+spa"' in seen["config"]
    assert not Path(seen["path"]).exists()  # temp copy removed
    config.setNumClients.assert_called_once_with(extract_text.TIKA_WORKERS)
    config.addJvmArg.assert_any_call("-Xmx768m")
    config.setTimeoutLimits.assert_called_once_with(fake_java.TimeoutLimits.return_value)
    parser = fake_java.ForkParser.return_value
    parser.start.assert_called_once_with()
    extract_text.close_tika()
    parser.close.assert_called_once_with()


def test_init_tika_fails_on_a_missing_config(tmp_path, monkeypatch):
    monkeypatch.setenv("TIKA_CONFIG", str(tmp_path / "missing.json"))
    monkeypatch.setattr(extract_text, "init_jvm", lambda: None)
    with pytest.raises(FileNotFoundError):
        extract_text.init_tika()


OCR_CONFIG = '{"text-recognizers": [{"tesseract-ocr-parser": {"language": "eng"}}]}'


def test_other_languages_come_from_the_ocr_languages_volume(tmp_path, monkeypatch):
    monkeypatch.setattr(extract_text, "OCR_LANGUAGES_DIR", tmp_path)
    monkeypatch.delenv("TESSDATA_PREFIX", raising=False)
    (tmp_path / "deu.traineddata").write_bytes(b"")
    (tmp_path / "script").mkdir()
    (tmp_path / "script" / "Latin.traineddata").write_bytes(b"")
    extract_text.use_ocr_languages(OCR_CONFIG, "eng+deu+script/Latin")
    assert os.environ["TESSDATA_PREFIX"] == str(tmp_path)


def test_a_missing_language_stops_tika_naming_it(tmp_path, monkeypatch):
    monkeypatch.setattr(extract_text, "OCR_LANGUAGES_DIR", tmp_path)
    monkeypatch.delenv("TESSDATA_PREFIX", raising=False)
    with pytest.raises(RuntimeError, match="OCR languages chi_sim aren't in"):
        extract_text.use_ocr_languages(OCR_CONFIG, "eng+chi_sim")
    assert "TESSDATA_PREFIX" not in os.environ


@pytest.mark.parametrize(("config", "languages"), [(OCR_CONFIG, "eng"), ('{"text-recognizers": []}', "eng+deu")])
def test_english_only_or_no_ocr_needs_no_volume(tmp_path, monkeypatch, config, languages):
    monkeypatch.setattr(extract_text, "OCR_LANGUAGES_DIR", tmp_path / "missing")
    monkeypatch.delenv("TESSDATA_PREFIX", raising=False)
    extract_text.use_ocr_languages(config, languages)
    assert "TESSDATA_PREFIX" not in os.environ
