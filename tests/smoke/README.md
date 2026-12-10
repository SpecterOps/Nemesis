# End-to-end smoke tests

Upload synthetic files to a **running** Nemesis, wait for their enrichment workflows, and check what came out. Every
input is generated in `generators.py`: nothing is read from disk or downloaded.

| File | Purpose |
| --- | --- |
| `generators.py` | Reusable builders: ZipCrypto zip with mixed members, nested zips, a docm with a real `vbaProject.bin` (minimal compound file + MS-OVBA streams) and no `docProps/core.xml`, an agile-encrypted docx, an RC4-encrypted PDF, KeePass 1.x/KDBX 3/KDBX 4 headers, native and .NET PE32+ images, a fake GitHub token, text ending in the base64 DPAPI signature, a YARA marker and a condition-only rule |
| `nemesis_client.py` | Upload and manual enrichments (REST API); YARA rules and workflow/enrichment/finding lookups (Hasura) |
| `test_stack.py` | The smoke tests; skipped unless `NEMESIS_SMOKE_URL` is set |
| `test_generators.py` | Offline checks that the generators produce valid files (no stack needed) |

## What is checked

| Test | Expectation |
| --- | --- |
| `test_zip_with_encrypted_members_extracts_only_plain_members` | Running `container_contents` on a zip with plain and ZipCrypto members extracts only the plain ones |
| `test_nested_zips_stop_at_max_nesting_level` | Extracting level by level works up to `MAX_EXTRACTION_NESTING_LEVEL` (8); the archive at that level is not extracted |
| `test_docm_without_core_xml_reports_macros` | `office_doc` routes a zip-ordered docm by content and reports its macro (`macro_detected`) despite the missing `core.xml` |
| `test_encrypted_docx_yields_hash_finding` / `test_encrypted_pdf_yields_hash_finding` | `encrypted_office_document` / `encrypted_pdf` findings with a crackable hash |
| `test_keepass_database_finding[kdb1,kdbx3,kdbx4]` | `encrypted_kdbx` finding and the right `format` / `major_version` |
| `test_pe_dotnet_detection[native,dotnet]` | `pe` reports `is_dotnet` false / true (with the metadata version) |
| `test_dotnet_service_analyzes_a_managed_assembly` | The .NET service reads the assembly from the object store and its `dotnet_service` result is stored |
| `test_condition_only_yara_rule_alerts_once` | A rule without strings, added through Hasura and picked up by the workers on their own, yields exactly one `yara_match` finding |
| `test_yara_rule_that_does_not_compile_records_its_error` | A rule that does not compile gets its error in `yara_rules.compile_error`; disabling the rule clears it |
| `test_fake_github_token_yields_titus_finding` | Titus reports the token as a credential |
| `test_dpapi_signature_at_end_of_file_does_not_hang` | A file ending in the DPAPI base64 signature finishes its workflow, with `dpapi_blob` run and not failed |

Each test uses its own files in a project named `smoke-<timestamp>-<random>`, so tests are independent. The run
creates that project and deletes its data when it ends (a project that holds data can't be deleted). A run takes
about a minute, most of it the nested-archive test.

The YARA tests leave their rules behind **disabled**: through Hasura, users can insert and
update YARA rules but not delete them. Delete `nemesis_smoke_*` rules from the Hasura console if they bother you.

## Running

The suite needs `pytest`, `httpx` and, for the generators, `msoffcrypto-tool`. The enrichment modules' environment has
all of them (plus `oletools`, `lief`, `pymupdf` and `yara-x`, which `test_generators.py` uses to validate the files):

```bash
./tools/install_dev_env.sh   # or: cd libs/file_enrichment_modules && uv sync
PY=libs/file_enrichment_modules/.venv/bin/python
```

### Through Traefik (the normal way)

```bash
NEMESIS_SMOKE_URL=https://localhost:7443 NEMESIS_API_TOKEN='nem_...' \
NEMESIS_SMOKE_VERIFY_TLS=0 \
$PY -m pytest tests/smoke -v
```

`NEMESIS_SMOKE_VERIFY_TLS=0` accepts the default self-signed certificate.

`NEMESIS_API_TOKEN` is an API token of an account with the Admin role, created in the web interface under
**Settings > API tokens** and not limited to projects: the suite creates its own project, uploads to it, runs
enrichments, adds a YARA rule and reads the results through Hasura.

### Directly on the Docker network

Talks to `web-api` and `hasura` without Traefik, with the same `NEMESIS_API_TOKEN`. From a
container on the `nemesis_internal` network the defaults work:

```bash
NEMESIS_SMOKE_MODE=direct NEMESIS_SMOKE_URL=http://web-api:8000 NEMESIS_API_TOKEN='nem_...' \
python -m pytest tests/smoke
```

On a Linux Docker host the containers' bridge addresses are reachable from the host too:

```bash
ip() { docker inspect -f '{{(index .NetworkSettings.Networks "nemesis_internal").IPAddress}}' "$1"; }
NEMESIS_SMOKE_MODE=direct NEMESIS_API_TOKEN='nem_...' \
NEMESIS_SMOKE_URL=http://$(ip nemesis-web-api-1):8000 \
NEMESIS_SMOKE_HASURA_URL=http://$(ip nemesis-hasura-1):8080/v1/graphql \
$PY -m pytest tests/smoke -v
```

### Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `NEMESIS_SMOKE_URL` | (unset: tests skipped) | Traefik base URL, or the web-api root in direct mode |
| `NEMESIS_SMOKE_MODE` | `traefik` | `traefik` (API under `/api`, Hasura under `/hasura`) or `direct` |
| `NEMESIS_SMOKE_HASURA_URL` | derived from the mode | Hasura GraphQL endpoint |
| `NEMESIS_API_TOKEN` | (required) | API token of an Admin account, not limited to projects |
| `NEMESIS_SMOKE_VERIFY_TLS` | `1` | `0` to skip TLS verification |
| `NEMESIS_SMOKE_TIMEOUT` | `180` | Seconds to wait for a workflow to finish |
| `NEMESIS_SMOKE_ASYNC_TIMEOUT` | `120` | Seconds to wait for asynchronous results (extracted files, Titus findings) |
| `NEMESIS_SMOKE_MAX_NESTING` | `8` | The stack's `MAX_EXTRACTION_NESTING_LEVEL` |
| `NEMESIS_SMOKE_YARA_TIMEOUT` | `60` | Seconds for a new or changed YARA rule to take effect (and its compile status to appear) |

Only the offline generator checks: `$PY -m pytest tests/smoke/test_generators.py`.
