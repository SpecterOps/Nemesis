"""Modules that parse an XML config whole skip a file over the size limit, without reading it."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from file_enrichment_modules import xml_limits
from file_enrichment_modules.filezilla import analyzer as filezilla
from file_enrichment_modules.group_policy_preferences import analyzer as gpp
from file_enrichment_modules.mcafee_sitelist import analyzer as mcafee
from file_enrichment_modules.unattend_xml import analyzer as unattend

MODULES = [
    (filezilla, filezilla.FileZillaParser, "_analyze_filezilla"),
    (gpp, gpp.GroupPolicyPreferencesParser, "_analyze_gpp_xml"),
    (mcafee, mcafee.McAfeeSiteListParser, "_analyze_sitelist_xml"),
    (unattend, unattend.UnattendParser, "_analyze_unattend_xml"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("module", "parser_class", "analyze"), MODULES)
@pytest.mark.parametrize("via_storage", [False, True])
@pytest.mark.parametrize(("over", "parsed"), [(0, True), (1, False)])
async def test_only_a_file_within_the_limit_is_parsed(
    monkeypatch, tmp_path, module, parser_class, analyze, via_storage, over, parsed
):
    path = tmp_path / "config.xml"
    path.write_text("<x/>")
    file_enriched = SimpleNamespace(object_id="id", project_id="project", size=xml_limits.MAX_XML_FILE_BYTES + over)
    monkeypatch.setattr(module, "get_file_enriched_async", AsyncMock(return_value=file_enriched))

    parser = parser_class.__new__(parser_class)
    parser.asyncpg_pool = None
    download = MagicMock()
    download.return_value.__aenter__ = AsyncMock(return_value=SimpleNamespace(name=str(path)))
    download.return_value.__aexit__ = AsyncMock(return_value=False)
    parser.storage = SimpleNamespace(download=download)
    analysis = AsyncMock(return_value="result")
    monkeypatch.setattr(parser, analyze, analysis)

    result = await parser.process("id", None if via_storage else str(path))

    assert result == ("result" if parsed else None)
    assert analysis.await_count == (1 if parsed else 0)
    assert download.call_count == (1 if parsed and via_storage else 0)
