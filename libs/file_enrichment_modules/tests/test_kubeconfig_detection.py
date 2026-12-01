"""Kubeconfig detection for JSON, quoted YAML and UTF-16 files (audit #143)."""

import codecs
import json

import pytest
import yaml
from file_enrichment_modules.kubeconfig.analyzer import KubeconfigParser, decode_text

from tests.harness import FileEnrichedFactory, ModuleTestHarness
from tests.test_kubeconfig_yaml_aliases import KUBECONFIG

QUOTED_YAML = KUBECONFIG.replace("apiVersion: v1", '"apiVersion": "v1"').replace("kind: Config", "kind: 'Config'")
JSON_CONFIG = json.dumps(yaml.safe_load(KUBECONFIG), indent="\t")
NOT_KUBECONFIG = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"


async def run(tmp_path, data: bytes, is_plaintext: bool = True):
    path = tmp_path / "config"
    path.write_bytes(data)
    harness = ModuleTestHarness()
    file_enriched = FileEnrichedFactory.create(
        object_id="kube", file_name="config", size=len(data), mime_type="text/plain", is_plaintext=is_plaintext
    )
    harness.register_file(object_id="kube", local_path=str(path), file_enriched=file_enriched)
    async with harness.create_module(KubeconfigParser) as module:
        should = await module.should_process("kube", str(path))
        result = await module.process("kube", str(path)) if should else None
    return should, result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("data", "is_plaintext"),
    [
        (KUBECONFIG.encode(), True),
        (QUOTED_YAML.encode(), True),
        (JSON_CONFIG.encode(), True),
        (codecs.BOM_UTF8 + KUBECONFIG.encode(), True),
        (codecs.BOM_UTF16_LE + KUBECONFIG.encode("utf-16-le"), True),
        (codecs.BOM_UTF16_LE + KUBECONFIG.encode("utf-16-le"), False),  # libmagic may not call UTF-16 plaintext
        (codecs.BOM_UTF16_BE + JSON_CONFIG.encode("utf-16-be"), True),
        (KUBECONFIG.encode("utf-16-le"), True),  # no BOM
    ],
    ids=["yaml", "quoted-yaml", "json", "utf8-bom", "utf16le-bom", "utf16le-not-plaintext", "utf16be-json", "utf16le"],
)
async def test_detected_and_parsed(tmp_path, data, is_plaintext):
    should, result = await run(tmp_path, data, is_plaintext)
    assert should is True
    assert result is not None
    assert result.results["clusters"][0]["server"] == "https://k8s.example:6443"
    assert result.results["has_credentials"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("data", "is_plaintext"),
    [
        (NOT_KUBECONFIG.encode(), True),
        (NOT_KUBECONFIG.encode("utf-16"), True),
        (KUBECONFIG.encode(), False),  # binary file without a UTF-16 BOM
        (b"\x00\x01\x02kind: Config", True),
    ],
    ids=["deployment", "deployment-utf16", "not-plaintext", "binary"],
)
async def test_not_detected(tmp_path, data, is_plaintext):
    should, _ = await run(tmp_path, data, is_plaintext)
    assert should is False


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"abc", "abc"),
        (codecs.BOM_UTF8 + b"abc", "abc"),
        (codecs.BOM_UTF16_LE + "abc".encode("utf-16-le"), "abc"),
        (codecs.BOM_UTF16_BE + "abc".encode("utf-16-be"), "abc"),
        ("abcdef".encode("utf-16-le"), "abcdef"),
        (b"\xff\xfeA", "�"),  # truncated UTF-16 does not raise
        (b"caf\xe9", "caf�"),
    ],
)
def test_decode_text(data, expected):
    assert decode_text(data) == expected
