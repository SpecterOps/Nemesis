"""Models for decompilation requests/results and symbol stores."""

import json
import re
from datetime import UTC, datetime
from uuid import UUID

import pytest
from common.models import (
    DecompilationMetadata,
    DecompilationProgress,
    DecompilerEnrichmentResult,
    DecompileRequest,
    ExternalEnrichmentResult,
    SymbolStore,
    decompilation_placeholder,
    decompilation_placeholder_id,
)
from common.projects import DEFAULT_PROJECT_ID
from pydantic import TypeAdapter, ValidationError

OID = "00000000-0000-0000-0000-000000000001"


class TestSymbolStore:
    def test_trailing_slash_is_dropped(self):
        store = SymbolStore(name="Microsoft", url="https://msdl.microsoft.com/download/symbols/")
        assert store.url == "https://msdl.microsoft.com/download/symbols"
        assert (store.enabled, store.auth_type) == (False, "none")  # disabled unless enabled explicitly

    @pytest.mark.parametrize(
        "url",
        [
            "ftp://symbols.example.com",
            "file:///etc/passwd",
            "https://",
            "https://user:pass@symbols.example.com",
            "https://symbols.example.com/?token=x",
            "https://symbols.example.com/#frag",
            "symbols.example.com",
        ],
    )
    def test_bad_urls_are_rejected(self, url):
        with pytest.raises(ValidationError):
            SymbolStore(name="s", url=url)

    @pytest.mark.parametrize("name", ["", " lead", "a/b", "x" * 65, "semi;colon"])
    def test_bad_names_are_rejected(self, name):
        with pytest.raises(ValidationError):
            SymbolStore(name=name, url="https://s.example.com")

    def test_unknown_auth_type_is_rejected(self):
        with pytest.raises(ValidationError):
            SymbolStore(name="s", url="https://s.example.com", auth_type="digest")  # ty: ignore[invalid-argument-type]


class TestDecompileRequest:
    def test_defaults_to_resolving_symbols(self):
        assert (
            DecompileRequest(object_id=UUID(OID), project_id=DEFAULT_PROJECT_ID, decompiler="kuna").resolve_symbols
            is True
        )

    @pytest.mark.parametrize("name", ["Kuna", "../kuna", "", "a" * 33, "ida pro"])
    def test_bad_decompiler_names_are_rejected(self, name):
        with pytest.raises(ValidationError):
            DecompileRequest(object_id=UUID(OID), project_id=DEFAULT_PROJECT_ID, decompiler=name)


def _result(**over):
    meta = {"decompiler": "kuna", "status": "completed", "file_name": "a.zip", "display_title": "Decompilation"}
    data = {
        "object_id": OID,
        "project_id": str(DEFAULT_PROJECT_ID),
        "module_name": "decompiler",
        "decompiler": "kuna",
        "status": "completed",
        "transforms": [{"type": "decompilation", "object_id": OID, "metadata": meta}],
    }
    return data | over


class TestDecompilerResult:
    def test_is_a_member_of_the_external_result_union(self):
        result = TypeAdapter(ExternalEnrichmentResult).validate_python(_result())
        assert isinstance(result, DecompilerEnrichmentResult)
        assert result.findings == [] and result.has_results

    def test_stored_per_backend(self):
        stored = DecompilerEnrichmentResult.model_validate(_result()).to_enrichment_result()
        assert stored.module_name == "decompiler:kuna"
        assert stored.results == {"decompiler": "kuna", "status": "completed", "error": None, "symbols": None}
        (transform,) = stored.transforms
        assert transform.type == "decompilation"
        # Optional fields left unset are not stored as nulls
        assert transform.metadata == {
            "decompiler": "kuna",
            "status": "completed",
            "file_name": "a.zip",
            "display_title": "Decompilation",
            "offer_as_download": False,
        }

    def test_a_run_always_records_at_least_one_transform(self):
        with pytest.raises(ValidationError):
            DecompilerEnrichmentResult.model_validate(_result(transforms=[]))

    @pytest.mark.parametrize("transform_type", ["screenshot", "decompiled_source", "disassembly", "pdb"])
    def test_a_run_stores_only_its_zip_or_log(self, transform_type):
        data = _result()
        data["transforms"][0]["type"] = transform_type
        with pytest.raises(ValidationError):
            DecompilerEnrichmentResult.model_validate(data)

    @pytest.mark.parametrize("status", ["queued", "running"])
    def test_a_result_holds_only_finished_transforms(self, status):
        data = _result()
        data["transforms"][0]["metadata"]["status"] = status
        with pytest.raises(ValidationError, match="finished"):
            DecompilerEnrichmentResult.model_validate(data)


class TestRunInProgress:
    def test_placeholder_is_a_queued_decompilation_without_a_file(self):
        requested = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
        placeholder = decompilation_placeholder(
            DecompileRequest(
                object_id=UUID(OID), project_id=DEFAULT_PROJECT_ID, decompiler="kuna", resolve_symbols=False
            ),
            requested,
        )
        assert placeholder.type == "decompilation"
        assert placeholder.object_id == decompilation_placeholder_id(UUID(OID), "kuna")
        assert json.loads(placeholder.metadata.model_dump_json(exclude_none=True)) == {
            "decompiler": "kuna",
            "status": "queued",
            "file_name": "",
            "display_title": "Decompilation (kuna)",
            "offer_as_download": False,
            "symbols": {"requested": False, "cached": False},
            "requested_at": "2026-12-01T10:00:00Z",
            "updated_at": "2026-12-01T10:00:00Z",
        }

    def test_progress_timestamps_must_carry_a_timezone(self):
        with pytest.raises(ValidationError):
            DecompilationMetadata(
                decompiler="kuna", status="running", file_name="", display_title="t", updated_at="2026-12-01T10:00:00"
            )

    @pytest.mark.parametrize(
        "progress",
        [{"phase": "linking"}, {"phase": "decompiling", "functions_done": -1}, {"functions_done": 1}],
    )
    def test_bad_progress_is_rejected(self, progress):
        with pytest.raises(ValidationError):
            DecompilationProgress.model_validate(progress)

    def test_progress_round_trips_from_json(self):
        raw = '{"phase": "decompiling", "functions_done": 62, "functions_total": 310}'
        progress = DecompilationProgress.model_validate_json(raw)
        assert json.loads(progress.model_dump_json(exclude_none=True)) == json.loads(raw)


def test_a_result_carries_its_zip_as_a_derived_file():
    data = _result(derived_files=[{"object_id": OID, "path_suffix": "a.exe.kuna.zip"}])
    assert DecompilerEnrichmentResult.model_validate(data).derived_files[0].path_suffix == "a.exe.kuna.zip"
    assert DecompilerEnrichmentResult.model_validate(_result()).derived_files == []
    with pytest.raises(ValidationError):
        DecompilerEnrichmentResult.model_validate(
            _result(derived_files=[{"object_id": OID, "path_suffix": "../x.zip"}])
        )


def test_a_run_has_exactly_one_transform():
    data = _result()
    data["transforms"].append(data["transforms"][0])
    with pytest.raises(ValidationError):
        DecompilerEnrichmentResult.model_validate(data)


def test_symbols_report_a_cached_pdb():
    from common.models import DecompilerSymbols

    assert DecompilerSymbols(requested=True).model_dump() == {
        "requested": True, "store": None, "cached": False, "pdb_name": None, "guid": None, "age": None, "lookups": None,
    }  # fmt: skip


class TestDecompilerOptions:
    @staticmethod
    def offered():
        from common.models import DecompilerOption

        return [
            DecompilerOption.model_validate(
                {"name": "mode", "label": "Effort", "default": "auto", "choices": [{"value": "auto", "label": "Auto"}, {"value": "fast", "label": "Fast"}]}
            ),
            DecompilerOption.model_validate(
                {"name": "language", "label": "Show code as", "default": "c", "choices": [{"value": "c", "label": "C"}, {"value": "rust", "label": "Rust"}]}
            ),
        ]  # fmt: skip

    def test_defaults_fill_what_was_not_requested(self):
        from common.models import resolve_decompiler_options

        assert resolve_decompiler_options(self.offered(), {}) == {"mode": "auto", "language": "c"}
        assert resolve_decompiler_options(self.offered(), {"language": "rust"}) == {"mode": "auto", "language": "rust"}
        assert resolve_decompiler_options([], {}) == {}

    @pytest.mark.parametrize(
        ("requested", "error"),
        [({"effort": "x"}, "unknown option(s): effort"), ({"mode": "slow"}, "mode must be one of auto, fast")],
    )
    def test_unknown_options_and_values_are_rejected(self, requested, error):
        from common.models import resolve_decompiler_options

        with pytest.raises(ValueError, match=re.escape(error)):
            resolve_decompiler_options(self.offered(), requested)

    def test_an_option_default_must_be_one_of_its_choices(self):
        from common.models import DecompilerOption

        with pytest.raises(ValidationError, match="not one of the choices"):
            DecompilerOption.model_validate(
                {"name": "mode", "label": "E", "default": "x", "choices": [{"value": "a", "label": "A"}]}
            )
        with pytest.raises(ValidationError):
            DecompilerOption.model_validate({"name": "mode", "label": "E", "default": "a", "choices": []})

    @pytest.mark.parametrize(
        "options",
        [{"Mode": "fast"}, {"mode": "Fast"}, {"mode": "../x"}, {"mode": ""}, {f"o{i}": "a" for i in range(17)}],
    )
    def test_request_options_are_names_and_plain_values(self, options):
        with pytest.raises(ValidationError):
            DecompileRequest(object_id=UUID(OID), project_id=DEFAULT_PROJECT_ID, decompiler="kuna", options=options)

    def test_request_options_default_to_none(self):
        request = DecompileRequest(
            object_id=UUID(OID),
            project_id=DEFAULT_PROJECT_ID,
            decompiler="kuna",
            options={"mode": "fast", "language": "rust"},
        )
        assert request.options == {"mode": "fast", "language": "rust"}
        assert DecompileRequest(object_id=UUID(OID), project_id=DEFAULT_PROJECT_ID, decompiler="kuna").options == {}

    def test_the_placeholder_records_the_requested_options(self):
        request = DecompileRequest(
            object_id=UUID(OID), project_id=DEFAULT_PROJECT_ID, decompiler="kuna", options={"mode": "fast"}
        )
        metadata = decompilation_placeholder(request, datetime(2026, 12, 1, tzinfo=UTC)).metadata
        assert metadata.options == {"mode": "fast"}
        assert (
            decompilation_placeholder(
                DecompileRequest(object_id=UUID(OID), project_id=DEFAULT_PROJECT_ID, decompiler="kuna"),
                datetime(2026, 12, 1, tzinfo=UTC),
            ).metadata.options
            is None
        )


@pytest.mark.parametrize("status", ["found", "unknown", ""])
def test_a_symbol_lookup_reports_why_a_store_had_no_pdb(status):
    from common.models import SymbolLookup

    assert SymbolLookup(store="Microsoft", status="blocked", error="x").status == "blocked"
    with pytest.raises(ValidationError):
        SymbolLookup(store="Microsoft", status=status)
