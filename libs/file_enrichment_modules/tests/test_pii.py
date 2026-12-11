"""PII analysis of files beyond spaCy's 1M-character limit (audit #60).

Presidio's engine is replaced by a regex fake that, like spaCy, refuses texts over 1M characters.
"""

import re
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from file_enrichment_modules.pii import analyzer as pii_module
from file_enrichment_modules.pii.analyzer import PIIAnalyzer, iter_chunks
from presidio_analyzer import RecognizerResult

from tests.harness import TEST_PROJECT_ID

SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


class FakeEngine:
    def __init__(self):
        self.lengths = []

    def analyze(self, text, entities, language):
        if len(text) > 1_000_000:
            raise ValueError("[E088] Text of length exceeds maximum of 1000000")
        self.lengths.append(len(text))
        return [RecognizerResult("US_SSN", m.start(), m.end(), 0.85) for m in SSN.finditer(text)]


@pytest.fixture
def analyzer(monkeypatch):
    a = PIIAnalyzer.__new__(PIIAnalyzer)
    a.size_limit = 10_000_000
    a.storage = SimpleNamespace(upload_file=AsyncMock(side_effect=lambda path, project_id: uuid4()))
    engine = FakeEngine()
    monkeypatch.setattr(a, "_get_analyzer", lambda: engine)
    return a, engine


async def analyze(analyzer, tmp_path, content: str):
    path = tmp_path / "data.txt"
    path.write_text(content)
    return await analyzer._analyze_pii(
        str(path), SimpleNamespace(file_name="data.txt", object_id=uuid4(), project_id=TEST_PROJECT_ID)
    )


def offsets(result) -> list[int]:
    return [m["offset"] for m in result.results["pii_detected"]["Social Security Number"]]


@pytest.mark.asyncio
async def test_file_over_one_million_characters_is_analyzed(analyzer, tmp_path):
    a, engine = analyzer
    filler = "x" * 99 + "\n"
    content = filler * 15_000 + "ssn 123-45-6789\n" + filler * 15_000 + "ssn 987-65-4321\n"
    result = await analyze(a, tmp_path, content)
    assert len(content) > 3_000_000
    found = offsets(result)
    assert found == [content.index("123-45-6789"), content.index("987-65-4321")]
    assert max(engine.lengths) <= pii_module.PII_CHUNK_CHARS
    assert result.findings[0].finding_name == "pii_detected"


@pytest.mark.asyncio
async def test_value_on_chunk_boundary_reported_once(analyzer, tmp_path, monkeypatch):
    a, _ = analyzer
    monkeypatch.setattr(pii_module, "PII_CHUNK_CHARS", 1000)
    monkeypatch.setattr(pii_module, "PII_CHUNK_OVERLAP_CHARS", 100)
    # No line breaks, so chunks are cut mid-text; place SSNs across every possible boundary position
    content = "".join(f"{'y' * 37} 123-45-{i:04d} " for i in range(300))
    result = await analyze(a, tmp_path, content)
    expected = [m.start() for m in SSN.finditer(content)]
    assert offsets(result) == expected


@pytest.mark.asyncio
async def test_no_pii_no_finding(analyzer, tmp_path):
    a, _ = analyzer
    result = await analyze(a, tmp_path, "nothing here\n" * 10)
    assert not result.findings


@pytest.mark.asyncio
async def test_invalid_utf8_does_not_fail(analyzer, tmp_path):
    a, _ = analyzer
    path = tmp_path / "bin.txt"
    path.write_bytes(b"\xff\xfe ssn 123-45-6789 \x80")
    result = await a._analyze_pii(
        str(path), SimpleNamespace(file_name="bin.txt", object_id=uuid4(), project_id=TEST_PROJECT_ID)
    )
    assert offsets(result) == [5]  # offsets are into the decoded text


@pytest.mark.asyncio
async def test_size_limit_respected(analyzer, tmp_path):
    a, engine = analyzer
    a.size_limit = 50
    result = await analyze(a, tmp_path, "a" * 60 + " 123-45-6789")
    assert not result.findings
    assert sum(engine.lengths) == 50


@pytest.mark.parametrize("length", [0, 1, 999, 1000, 1001, 5432])
def test_owned_ranges_tile_content(length):
    content = ("abc\n" * 2000)[:length]
    chunks = list(iter_chunks(content, 1000, 100))
    assert sum(own_end - own_start for _, _, own_start, own_end in chunks) == length
    position = 0
    for offset, text, own_start, own_end in chunks:
        assert own_start == position
        assert offset <= own_start <= own_end <= offset + len(text)
        assert content[offset : offset + len(text)] == text
        assert len(text) <= 1000
        position = own_end


def test_a_missing_model_names_how_to_get_it(monkeypatch, tmp_path):
    # PII detection on without the pii-model volume: a clear error, not spaCy's download attempt
    monkeypatch.setattr(pii_module, "PII_MODEL_PATH", tmp_path / "en_core_web_lg")
    with pytest.raises(RuntimeError, match="ENABLE_PII_DETECTION=true"):
        pii_module._new_analyzer_engine()
