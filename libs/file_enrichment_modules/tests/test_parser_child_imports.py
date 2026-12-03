"""Modules whose functions run in isolated child processes must not pull in the storage/database/DPAPI stack."""

import subprocess
import sys

import pytest

FORBIDDEN = (
    "common.storage",
    "nemesis_dpapi",
    "dapr",
    "asyncpg",
    "minio",
    "file_enrichment_modules.module_loader",
)


@pytest.mark.parametrize(
    "module",
    [
        "file_enrichment_modules.lsass_dump.parsing",
        "file_enrichment_modules.registry_hive.parsing",
        "file_enrichment_modules.pdf.parsing",
        "file_enrichment_modules.office_doc.parsing",
        "file_enrichment_modules.certificate.parsing",
    ],
)
def test_child_module_imports_no_service_stack(module):
    code = f"import sys, {module}; print('LOADED:' + ','.join(m for m in {FORBIDDEN!r} if m in sys.modules))"
    result = subprocess.run([sys.executable, "-P", "-c", code], capture_output=True, text=True, timeout=60, check=True)
    assert result.stdout.splitlines()[-1] == "LOADED:"
