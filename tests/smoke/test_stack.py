"""End-to-end smoke tests against a running Nemesis (skipped unless NEMESIS_SMOKE_URL is set; see README.md).

Each test uploads its own synthetic file(s) into this run's project, waits for the enrichment workflow, and checks the
outcome through the REST API and Hasura.
"""

import json
import os
import time
import uuid

import generators as gen
import pytest
from nemesis_client import NemesisClient, SmokeError, wait_for

MAX_NESTING = int(os.getenv("NEMESIS_SMOKE_MAX_NESTING", "8"))  # MAX_EXTRACTION_NESTING_LEVEL of the stack
ASYNC_RESULT_TIMEOUT = float(os.getenv("NEMESIS_SMOKE_ASYNC_TIMEOUT", "120"))
# Seconds for a saved YARA rule to take effect in every file-enrichment worker (they check every few seconds)
YARA_RULE_TIMEOUT = float(os.getenv("NEMESIS_SMOKE_YARA_TIMEOUT", "60"))


def _results(result_data: dict) -> dict:
    """The module's own results inside a stored EnrichmentResult."""
    return result_data.get("results") or {}


def _single_enrichment(nemesis: NemesisClient, object_id: str, module: str, wf: dict) -> dict:
    rows = nemesis.enrichments(object_id, module)
    assert rows, (
        f"no '{module}' enrichment stored for {object_id}; workflow success={wf['enrichments_success']} "
        f"failure={wf['enrichments_failure']}"
    )
    return _results(rows[-1])


def _assert_module_ok(wf: dict, module: str) -> None:
    failed = [f for f in wf["enrichments_failure"] if f.split(":", 1)[0] == module]
    assert not failed, f"module '{module}' failed: {failed}"


def _upload_and_wait(nemesis: NemesisClient, project_id: str, data: bytes, filename: str) -> tuple[str, dict]:
    object_id = nemesis.upload(data, filename, project_id)
    return object_id, nemesis.wait_for_completed(object_id)


# ---------------------------------------------------------------------------------------------------------------------
# Containers
# ---------------------------------------------------------------------------------------------------------------------


def test_zip_with_encrypted_members_extracts_only_plain_members(nemesis, project_id):
    plain = {"readme.txt": b"plain member one\n", "docs/notes.txt": b"plain member two\n"}
    encrypted = {"secret.txt": b"encrypted member\n", "keys/id_rsa": b"-----BEGIN OPENSSH PRIVATE KEY-----\n"}
    data = gen.build_zip_with_encrypted_members(plain, encrypted)
    zip_id, _wf = _upload_and_wait(nemesis, project_id, data, "mixed_encryption.zip")
    fe = nemesis.file_enriched(zip_id)
    assert fe["is_container"], f"zip not recognized as a container: mime={fe['mime_type']} magic={fe['magic_type']}"

    response = nemesis.run_enrichment("container_contents", zip_id)
    assert response.get("status") == "started", f"container_contents did not start: {response}"

    expected = {name.rsplit("/", 1)[-1] for name in plain}
    children = wait_for(
        lambda: (c := nemesis.children(zip_id)) and len(c) >= len(expected) and c,
        ASYNC_RESULT_TIMEOUT,
        f"{len(expected)} extracted members of {zip_id}",
        2.0,
    )
    time.sleep(5)  # give a wrongly extracted encrypted member the chance to show up too
    names = {c["file_name"] for c in nemesis.children(zip_id)}
    assert names == expected, f"extracted {sorted(names)}, expected only the plain members {sorted(expected)}"
    assert all(c["nesting_level"] == 1 for c in children), children
    rows = nemesis.enrichments(zip_id, "container_contents")
    assert rows, "container_contents stored no result"


def test_nested_zips_stop_at_max_nesting_level(nemesis, project_id):
    """Extract level by level (as a user clicking "Extract" in the UI would); the archive at MAX_NESTING is not."""
    data = gen.build_nested_zips(MAX_NESTING + 2)
    current, _ = _upload_and_wait(nemesis, project_id, data, "level0.zip")
    for level in range(MAX_NESTING):
        response = nemesis.run_enrichment("container_contents", current)
        assert response.get("status") == "started", f"extraction at level {level} did not start: {response}"
        child_name = f"level{level + 1}.zip"
        child = wait_for(
            lambda cur=current, name=child_name: next(
                (c for c in nemesis.children(cur) if c["file_name"] == name), None
            ),
            ASYNC_RESULT_TIMEOUT,
            f"{child_name} extracted from level {level}",
            2.0,
        )
        assert child["nesting_level"] == level + 1, f"{child_name} has nesting_level {child['nesting_level']}"
        nemesis.wait_for_completed(child["object_id"])
        current = child["object_id"]

    # `current` is now at nesting level MAX_NESTING: extracting it must produce nothing
    nemesis.run_enrichment("container_contents", current)
    time.sleep(20)
    leaked = nemesis.children(current)
    assert not leaked, f"archive at nesting level {MAX_NESTING} was extracted anyway: {leaked}"


# ---------------------------------------------------------------------------------------------------------------------
# Office / PDF
# ---------------------------------------------------------------------------------------------------------------------


def test_docm_without_core_xml_reports_macros(nemesis, project_id):
    object_id, wf = _upload_and_wait(nemesis, project_id, gen.build_docm_without_core_xml(), "macro_no_core.docm")
    _assert_module_ok(wf, "office_doc")
    results = _single_enrichment(nemesis, object_id, "office_doc", wf)
    assert "error" not in results, f"office_doc reported an error: {results.get('error')}"
    assert results.get("title") is None
    assert results.get("has_macros") is True, f"macros not detected: {results}"
    assert any("AutoOpen" in m.get("vba_code", "") for m in results["macros"]), results["macros"]
    names = [f["finding_name"] for f in nemesis.findings(object_id)]
    assert "macro_detected" in names, f"no macro_detected finding, findings={names}"


def test_encrypted_docx_yields_hash_finding(nemesis, project_id):
    object_id, wf = _upload_and_wait(nemesis, project_id, gen.build_encrypted_docx(), "encrypted.docx")
    _assert_module_ok(wf, "office_doc")
    results = _single_enrichment(nemesis, object_id, "office_doc", wf)
    assert results.get("is_encrypted") is True, results
    findings = [f for f in nemesis.findings(object_id) if f["finding_name"] == "encrypted_office_document"]
    assert len(findings) == 1, f"expected one encrypted_office_document finding, got {nemesis.findings(object_id)}"
    assert findings[0]["raw_data"]["encryption_hash"].startswith("$office$"), findings[0]["raw_data"]


def test_encrypted_pdf_yields_hash_finding(nemesis, project_id):
    object_id, wf = _upload_and_wait(nemesis, project_id, gen.build_encrypted_pdf(), "encrypted.pdf")
    _assert_module_ok(wf, "pdf")
    findings = [f for f in nemesis.findings(object_id) if f["finding_name"] == "encrypted_pdf"]
    assert len(findings) == 1, f"expected one encrypted_pdf finding, got {nemesis.findings(object_id)}; workflow={wf}"
    assert findings[0]["raw_data"]["encryption_hash"].startswith("$pdf$1*2*40*"), findings[0]["raw_data"]


# ---------------------------------------------------------------------------------------------------------------------
# KeePass
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("builder", "filename", "fmt", "major", "hash_marker"),
    [
        (gen.build_kdb, "vault.kdb", "KeePass 1.x (KDB)", 3, "$keepass$*1*"),
        (gen.build_kdbx3, "vault3.kdbx", "KeePass 2.x (KDBX)", 3, "$keepass$*2*"),
        (gen.build_kdbx4, "vault4.kdbx", "KeePass 2.x (KDBX)", 4, "$keepass$*4*"),
    ],
    ids=["kdb1", "kdbx3", "kdbx4"],
)
def test_keepass_database_finding(nemesis, project_id, builder, filename, fmt, major, hash_marker):
    object_id, wf = _upload_and_wait(nemesis, project_id, builder(), filename)
    _assert_module_ok(wf, "kdbx")
    results = _single_enrichment(nemesis, object_id, "kdbx", wf)
    assert results.get("format") == fmt, f"format {results.get('format')!r}, expected {fmt!r}"
    assert results.get("major_version") == major, results
    findings = [f for f in nemesis.findings(object_id) if f["finding_name"] == "encrypted_kdbx"]
    assert len(findings) == 1, f"expected one encrypted_kdbx finding, got {nemesis.findings(object_id)}"
    assert hash_marker in findings[0]["raw_data"]["encryption_hash"], findings[0]["raw_data"]


# ---------------------------------------------------------------------------------------------------------------------
# PE
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("dotnet", [False, True], ids=["native", "dotnet"])
def test_pe_dotnet_detection(nemesis, project_id, dotnet):
    name = "managed.exe" if dotnet else "native.exe"
    object_id, wf = _upload_and_wait(nemesis, project_id, gen.build_pe(dotnet=dotnet), name)
    _assert_module_ok(wf, "pe")
    results = _single_enrichment(nemesis, object_id, "pe", wf)
    assert "error" not in results, f"pe reported an error: {results.get('error')}"
    assert results["general_info"]["is_dotnet"] is dotnet, results["general_info"]
    if dotnet:
        assert results["dotnet"].get("metadata_version") == "v4.0.30319", results["dotnet"]
    else:
        assert results["dotnet"] == {}, results["dotnet"]


def test_dotnet_service_analyzes_a_managed_assembly(nemesis, project_id):
    """The .NET service reads the assembly from the object store (with its project's key) and its result is stored."""
    object_id, _ = _upload_and_wait(nemesis, project_id, gen.build_pe(dotnet=True), "managed_for_service.exe")

    def analyzed():
        return bool(nemesis.enrichments(object_id, "dotnet_service"))

    try:
        wait_for(analyzed, ASYNC_RESULT_TIMEOUT, "the dotnet_service result")
    except SmokeError as e:
        raise AssertionError(f"{e}; workflow={nemesis.workflow(object_id)}") from None


# ---------------------------------------------------------------------------------------------------------------------
# YARA
# ---------------------------------------------------------------------------------------------------------------------


def _yara_matches(nemesis: NemesisClient, object_id: str, rule_name: str) -> list[dict]:
    return [
        f
        for f in nemesis.findings(object_id)
        if f["finding_name"] == "yara_match" and f["raw_data"].get("match", {}).get("rule_name") == rule_name
    ]


def test_condition_only_yara_rule_alerts_once(nemesis, project_id):
    token = b"NSMK" + os.urandom(8)
    marker = gen.build_yara_marker(token)
    rule_name = f"nemesis_smoke_{uuid.uuid4().hex[:12]}"
    nemesis.add_yara_rule(project_id, rule_name, gen.condition_only_yara_rule(rule_name, marker))
    try:
        # A scan compiles the project's rules again when they changed, so the next upload should match; retried until
        # the deadline all the same
        deadline = time.monotonic() + YARA_RULE_TIMEOUT
        attempts = 0
        while True:
            attempts += 1
            object_id, wf = _upload_and_wait(nemesis, project_id, marker, f"yara_marker_{attempts}.bin")
            _assert_module_ok(wf, "yara")
            matches = _yara_matches(nemesis, object_id, rule_name)
            if matches or time.monotonic() >= deadline:
                break
            time.sleep(2)
        assert len(matches) == 1, (
            f"expected exactly one yara_match finding for {rule_name} (after {attempts} uploads), got {len(matches)}; "
            f"all findings={[(f['finding_name'], f['raw_data'].get('match', {}).get('rule_name')) for f in nemesis.findings(object_id)]}"
        )
        assert matches[0]["raw_data"]["match"]["rule_string_matches"] == []
        assert nemesis.yara_rule_compile_error(project_id, rule_name) is None
    finally:
        nemesis.disable_yara_rule(project_id, rule_name)


def test_yara_rule_that_does_not_compile_records_its_error(nemesis, project_id):
    rule_name = f"nemesis_smoke_broken_{uuid.uuid4().hex[:12]}"
    # An undefined identifier: the rule parses but does not compile
    nemesis.add_yara_rule(project_id, rule_name, f"rule {rule_name} {{ condition: no_such_identifier_{rule_name} }}\n")
    try:
        # The watcher compiles the project's changed rules within YARA_RULESET_CHECK_SECONDS, without any upload
        error = wait_for(
            lambda: nemesis.yara_rule_compile_error(project_id, rule_name),
            YARA_RULE_TIMEOUT,
            f"the compile error of {rule_name}",
            interval=2,
        )
        assert "no_such_identifier" in error, error
    finally:
        nemesis.disable_yara_rule(project_id, rule_name)
    # Disabling the rule clears its error
    wait_for(
        lambda: nemesis.yara_rule_compile_error(project_id, rule_name) is None,
        YARA_RULE_TIMEOUT,
        f"the compile error of the disabled {rule_name} to clear",
        interval=2,
    )


# ---------------------------------------------------------------------------------------------------------------------
# Plain text
# ---------------------------------------------------------------------------------------------------------------------


def test_fake_github_token_yields_titus_finding(nemesis, project_id):
    token = gen.fake_github_token()
    object_id, _ = _upload_and_wait(nemesis, project_id, gen.build_credential_text(token), "deploy_notes.txt")
    try:
        findings = nemesis.wait_for_findings(
            object_id,
            lambda f: f["origin_name"] == "titus" and token in json.dumps(f["raw_data"]),
            "a titus finding containing the token",
            timeout=ASYNC_RESULT_TIMEOUT,
        )
    except SmokeError as e:
        raise AssertionError(f"{e}; findings={nemesis.findings(object_id)}") from None
    assert findings[0]["category"] == "credential", findings[0]


def test_dpapi_signature_at_end_of_file_does_not_hang(nemesis, project_id):
    data = gen.build_text_ending_in_dpapi_signature()
    object_id = nemesis.upload(data, "ends_in_dpapi_signature.txt", project_id)
    wf = nemesis.wait_for_workflow(object_id, timeout=float(os.getenv("NEMESIS_SMOKE_DPAPI_TIMEOUT", "120")))
    assert wf["status"] == "COMPLETED", f"workflow ended {wf['status']}: {wf['enrichments_failure']}"
    _assert_module_ok(wf, "dpapi_blob")
    assert "dpapi_blob" in wf["enrichments_success"], (
        f"dpapi_blob did not run on a file with a DPAPI signature: success={wf['enrichments_success']}"
    )
