"""Tests for /files and /containers upload handling in web_api.main (#11, #166, #167, #172)."""

import asyncio
import hashlib
import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import ClassVar
from unittest.mock import AsyncMock

import pytest
import web_api.main as main
from conftest import TEST_PROJECT
from fastapi import HTTPException
from minio.error import S3Error

OBJECT_ID = uuid.uuid4()


def _metadata(**overrides) -> str:
    data = {"agent_id": "agent123", "project_id": str(TEST_PROJECT), "path": "C:\\Users\\bob\\file.txt"}
    data.update(overrides)
    return json.dumps(data)


@pytest.fixture
def submit_mock(monkeypatch):
    mock = AsyncMock(return_value=uuid.uuid4())
    monkeypatch.setattr(main, "submit_file", mock)
    return mock


@pytest.fixture
def upload_storage(mock_storage):
    mock_storage.upload_uploadfile.return_value = OBJECT_ID
    return mock_storage


def _post_file(client, metadata: str):
    return client.post("/files", files={"file": ("file.txt", b"hello")}, data={"metadata": metadata})


class TestUploadFile:
    def test_happy_path_normalizes_path_and_submits(self, client, upload_storage, submit_mock):
        response = _post_file(client, _metadata())
        assert response.status_code == 200
        assert response.json()["object_id"] == str(OBJECT_ID)
        file_model = submit_mock.await_args.args[0]
        assert file_model.path == "/C:/Users/bob/file.txt"
        assert not hasattr(file_model, "expiration")  # a file lives as long as its project
        upload_storage.delete_object.assert_not_called()

    def test_validation_error_returns_400_without_uploading(self, client, upload_storage, submit_mock):
        response = _post_file(client, json.dumps({"project_id": str(TEST_PROJECT), "path": "/x"}))  # agent_id missing
        assert response.status_code == 400
        assert any("agent_id" in err["loc"] for err in response.json()["detail"])
        upload_storage.upload_uploadfile.assert_not_called()
        submit_mock.assert_not_called()

    def test_invalid_json_returns_400(self, client, upload_storage, submit_mock):
        response = _post_file(client, "{not json")
        assert response.status_code == 400
        upload_storage.upload_uploadfile.assert_not_called()

    def test_non_object_json_returns_400(self, client, upload_storage, submit_mock):
        response = _post_file(client, "[1, 2]")
        assert response.status_code == 400

    def test_an_expiration_from_an_older_client_is_ignored(self, client, upload_storage, submit_mock):
        response = _post_file(client, _metadata(expiration="2001-01-01T00:00:00Z"))
        assert response.status_code == 200

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("agent_id", "a" * 256),
            ("source", "s" * 1001),
            ("path", "/dir/" + "f" * 256),
        ],
    )
    def test_metadata_too_long_rejected(self, client, upload_storage, submit_mock, field, value):
        response = _post_file(client, _metadata(**{field: value}))
        assert response.status_code == 400
        detail = str(response.json()["detail"])
        assert "too long" in detail or "at most" in detail
        upload_storage.upload_uploadfile.assert_not_called()

    @pytest.mark.parametrize("project", [{"project_id": "proj1"}, {"project_id": None}, {"project": "proj1"}])
    def test_the_project_is_named_by_its_id(self, client, upload_storage, submit_mock, project):
        metadata = {"agent_id": "a", "path": "/x", **project}
        response = _post_file(client, json.dumps(metadata))
        assert response.status_code == 400
        upload_storage.upload_uploadfile.assert_not_called()

    def test_metadata_at_limit_accepted(self, client, upload_storage, submit_mock):
        response = _post_file(client, _metadata(agent_id="a" * 255, path="/d/" + "f" * 255))
        assert response.status_code == 200

    @pytest.mark.parametrize(
        "error",
        [
            S3Error(None, "XMinioStorageFull", "Storage backend has reached its minimum free drive threshold", "/b/k",
                    "req", "host"),
            ConnectionRefusedError("connection refused"),
        ],
        ids=["store-full", "store-down"],
    )  # fmt: skip
    def test_storage_failure_is_a_clear_503(self, client, upload_storage, submit_mock, error):
        upload_storage.upload_uploadfile.side_effect = error
        response = _post_file(client, _metadata())
        assert response.status_code == 503
        assert response.json()["detail"] == "File storage is unavailable or full; check the storage service"
        submit_mock.assert_not_called()
        upload_storage.delete_object.assert_not_called()

    def test_publish_failure_deletes_uploaded_object(self, client, upload_storage, submit_mock):
        submit_mock.side_effect = RuntimeError("pubsub down")
        response = _post_file(client, _metadata())
        assert response.status_code == 500
        upload_storage.delete_object.assert_called_once_with(OBJECT_ID, project_id=TEST_PROJECT)

    def test_submit_http_error_deletes_object_and_keeps_status(self, client, upload_storage, submit_mock):
        submit_mock.side_effect = HTTPException(status_code=400, detail="missing")
        response = _post_file(client, _metadata())
        assert response.status_code == 400
        upload_storage.delete_object.assert_called_once_with(OBJECT_ID, project_id=TEST_PROJECT)

    def test_orphan_delete_failure_does_not_mask_error(self, client, upload_storage, submit_mock):
        submit_mock.side_effect = RuntimeError("pubsub down")
        upload_storage.delete_object.side_effect = RuntimeError("s3 down")
        response = _post_file(client, _metadata())
        assert response.status_code == 500
        assert "pubsub down" in response.json()["detail"]


class TestSubmitFile:
    def test_missing_object_returns_400(self, mock_storage):

        from common.models import File as FileModel

        mock_storage.check_file_exists.return_value = False
        file_model = FileModel(
            object_id=OBJECT_ID,
            agent_id="a",
            source="host://ws01",
            project_id=TEST_PROJECT,
            timestamp=datetime.now(UTC),
            path="/x",
        )
        with pytest.raises(HTTPException) as exc:
            asyncio.run(main.submit_file(file_model))
        assert exc.value.status_code == 400


def _post_container(client, filename="../../evil.zip", metadata=None):
    return client.post(
        "/containers",
        files={"file": (filename, b"PK\x03\x04data")},
        data={"metadata": metadata or _metadata(path="C:\\Users\\bob\\evil.zip")},
    )


def _row(status="extracted", outcome="succeeded", error=None, files=1, size=10, failed=0):
    return main.containers.ImportRow(status, outcome, error, files, size, failed)


@pytest.fixture
def imports(monkeypatch, upload_storage):
    """The coordinator and the import's row: imports.submitted holds each POST /imports body, imports.row is what the
    row reads once the extraction ended."""
    state = SimpleNamespace(submitted=[], row=_row(), deleted=[], exists=False)

    async def submit(body):
        state.submitted.append(body)
        state.exists = True

    async def wait(import_id):
        assert str(import_id) == state.submitted[-1]["import_id"]
        return state.row

    monkeypatch.setattr(main.containers, "submit_import", AsyncMock(side_effect=submit))
    monkeypatch.setattr(main.containers, "wait_for_extraction", wait)
    monkeypatch.setattr(main.containers, "read_import", lambda import_id: _row() if state.exists else None)
    monkeypatch.setattr(
        main, "_delete_orphaned_object", AsyncMock(side_effect=lambda oid, pid: state.deleted.append(oid))
    )
    state.storage = upload_storage
    return state


class TestSubmitContainer:
    def test_the_upload_is_staged_and_imported_with_its_normalized_path(self, client, imports):
        response = _post_container(client)
        assert response.status_code == 200
        (body,) = imports.submitted
        assert body["kind"] == "upload" and body["object_id"] == str(OBJECT_ID)
        assert body["path"] == "/C:/Users/bob/evil.zip"
        assert body["original_filename"].endswith("evil.zip") and body["original_size"] == 8
        assert body["archive_sha256"] == hashlib.sha256(b"PK\x03\x04data").hexdigest()
        assert body["project_id"] == str(TEST_PROJECT)
        assert response.json()["container_id"] == body["import_id"]
        imports.storage.upload_uploadfile.assert_awaited_once()
        assert imports.deleted == []  # the import deletes its upload when it ends

    def test_filters_travel_with_the_import_and_come_back_in_the_answer(self, client, imports):
        filters = {"include": ["*.txt"], "exclude": ["*.tmp"], "pattern_type": "glob"}
        response = _post_container(client, metadata=_metadata(path="/a.zip", file_filters=filters))
        assert imports.submitted[0]["file_filters"] == filters
        assert response.json()["filter_config"] == {
            "pattern_type": "glob",
            "include_patterns": ["*.txt"],
            "exclude_patterns": ["*.tmp"],
            "filters_enabled": True,
        }

    def test_a_storage_failure_imports_nothing(self, client, imports):
        imports.storage.upload_uploadfile.side_effect = RuntimeError("disk full")
        response = _post_container(client)
        assert response.status_code == 503
        assert imports.submitted == []

    def test_a_closed_project_in_storage_is_409(self, client, imports):
        imports.storage.upload_uploadfile.side_effect = main.ProjectClosedError("closed")
        assert _post_container(client).status_code == 409

    def test_an_import_that_did_not_start_deletes_the_staged_upload(self, client, imports, monkeypatch):
        monkeypatch.setattr(main.containers, "submit_import", AsyncMock(side_effect=main.containers.ImportNotStarted))
        response = _post_container(client)
        assert response.status_code == 503
        assert imports.deleted == [OBJECT_ID]

    def test_a_refused_import_answers_as_the_coordinator_did(self, client, imports, monkeypatch):
        refusal = main.containers.ImportRefused(409, "The project takes no new data")
        monkeypatch.setattr(main.containers, "submit_import", AsyncMock(side_effect=refusal))
        response = _post_container(client)
        assert response.status_code == 409 and response.json()["detail"] == "The project takes no new data"
        assert imports.deleted == [OBJECT_ID]

    def test_an_import_that_started_after_all_keeps_its_upload(self, client, imports, monkeypatch):
        async def lost_answer(body):
            imports.exists = True
            raise main.containers.ImportNotStarted

        monkeypatch.setattr(main.containers, "submit_import", AsyncMock(side_effect=lost_answer))
        assert _post_container(client).status_code == 503
        assert imports.deleted == []

    def test_long_filename_rejected(self, client, imports):
        response = _post_container(client, filename="a" * 300 + ".zip")
        assert response.status_code == 400
        assert imports.submitted == [] and imports.storage.upload_uploadfile.await_count == 0

    def test_a_path_too_long_for_an_import_is_rejected(self, client, imports):
        response = _post_container(client, metadata=_metadata(path="/" + "d" * 5000 + "/a.zip"))
        assert response.status_code == 400 and imports.submitted == []

    def test_validation_error_returns_400(self, client, imports):
        response = _post_container(client, metadata=json.dumps({"path": "/x"}))
        assert response.status_code == 400

    def test_without_a_path_the_file_name_is_the_containers_path(self, client, imports):
        assert _post_container(client, metadata=_metadata(path="")).status_code == 200
        assert imports.submitted[0]["path"] == imports.submitted[0]["original_filename"]
        assert imports.submitted[0]["path"].endswith("evil.zip")

    def test_uri_path_left_unchanged(self, client, imports):
        assert _post_container(client, metadata=_metadata(path="smb://host/share/a.zip")).status_code == 200
        assert imports.submitted[0]["path"] == "smb://host/share/a.zip"


class TestSubmitContainerOutcome:
    def test_success_keeps_the_original_shape(self, client, imports):
        body = _post_container(client).json()
        assert body["message"] == "Files extracted from container and processing initiated"
        assert body["success"] is True and body["error_message"] is None
        assert {"container_id", "estimated_files", "estimated_size", "filter_config"} <= body.keys()
        assert (body["estimated_files"], body["estimated_size"]) == (1, 10)

    @pytest.mark.parametrize("outcome", ["partial", "failed", "timed_out"])
    def test_a_partial_or_failed_extraction_is_reported(self, client, imports, outcome):
        imports.row = _row("failed", outcome, "2 file(s) could not be extracted", files=3, size=30)
        body = _post_container(client).json()
        assert body["success"] is False
        assert body["error_message"] == "2 file(s) could not be extracted"
        assert "failed or was partial" in body["message"]
        assert body["estimated_files"] == 3 and body["estimated_size"] == 30

    def test_an_unreadable_container_is_422(self, client, imports):
        imports.row = _row("failed", "unreadable", "The container could not be read (corrupt)", files=0)
        response = _post_container(client)
        assert response.status_code == 422
        assert "could not be read (corrupt)" in response.json()["detail"]

    def test_an_upload_that_is_no_archive_is_422(self, client, imports):
        message = "The file is not an archive or disk image that can be extracted"
        imports.row = _row("failed", "not_archive", message, files=0)
        response = _post_container(client)
        assert response.status_code == 422
        assert message in response.json()["detail"]

    def test_an_import_deleted_with_its_project_is_409(self, client, imports):
        imports.row = None
        assert _post_container(client).status_code == 409


class TestContainerStatus:
    STATUS: ClassVar[dict] = {
        "status": "extracting",
        "workflows_total": 4,
        "workflows_completed": 1,
        "workflows_failed": 1,
        "total_bytes_extracted": 100,
        "total_bytes_processed": 25,
        "processing_started_at": datetime(2026, 12, 16, tzinfo=UTC),
        "error_message": None,
    }

    def test_status_is_read_from_the_imports_row(self, client, monkeypatch):
        monkeypatch.setattr(main.containers, "container_status", lambda cid: self.STATUS)
        body = client.get("/containers/00000000-0000-0000-0000-0000000000c1/status").json()
        assert body["status"] == "extracting" and body["progress_percent_files"] == 50
        assert body["progress_percent_bytes"] == 25 and body["started_at"].startswith("2026-12-16")
        assert body["current_file"] is None

    def test_a_failed_import_says_why(self, client, monkeypatch):
        status = self.STATUS | {"status": "failed", "error_message": "The container could not be read (corrupt)"}
        monkeypatch.setattr(main.containers, "container_status", lambda cid: status)
        body = client.get("/containers/00000000-0000-0000-0000-0000000000c1/status").json()
        assert body["error"] == "The container could not be read (corrupt)"

    def test_status_unknown_container_404(self, client, monkeypatch):
        monkeypatch.setattr(main.containers, "container_status", lambda cid: None)
        assert client.get("/containers/00000000-0000-0000-0000-0000000000ff/status").status_code == 404


class TestUploadTimesAndRejections:
    @pytest.fixture
    def issues(self, monkeypatch):
        from common import data_issues

        calls = []
        monkeypatch.setattr(data_issues, "logger", type("L", (), {"warning": lambda self, e, **kw: calls.append(kw)})())
        return calls

    def test_naive_time_rejected_and_logged(self, client, upload_storage, submit_mock, issues):
        field = "timestamp"
        response = _post_file(client, _metadata(**{field: "2030-01-01T00:00:00"}))
        assert response.status_code == 400
        assert "timezone" in str(response.json()["detail"])
        upload_storage.upload_uploadfile.assert_not_called()
        assert any(c["kind"] == "rejected_input" and c["field"] == f"metadata.{field}" for c in issues)

    def test_offset_time_normalized_to_utc(self, client, upload_storage, submit_mock):
        response = _post_file(client, _metadata(timestamp="2026-01-01T02:00:00+02:00"))
        assert response.status_code == 200
        file_model = submit_mock.await_args.args[0]
        assert file_model.timestamp.utcoffset().total_seconds() == 0
        assert file_model.timestamp.hour == 0

    @pytest.mark.parametrize(("field", "value"), [("agent_id", ""), ("agent_id", "   "), ("source", "  ")])
    def test_blank_agent_or_source_rejected_and_logged(self, client, upload_storage, submit_mock, issues, field, value):
        response = _post_file(client, _metadata(**{field: value}))
        assert response.status_code == 400
        upload_storage.upload_uploadfile.assert_not_called()
        assert any(c["field"] == f"metadata.{field}" for c in issues)


class TestUploadOriginalFileDetails:
    def test_original_times_and_security_reach_the_file_message(self, client, upload_storage, submit_mock):
        response = _post_file(
            client,
            _metadata(
                creation_time="2024-01-01T00:00:00Z",
                modification_time="2024-01-02T00:00:00+02:00",
                security_info={"owner": "alice", "group": "staff", "mode": 0o100644},
            ),
        )
        assert response.status_code == 200
        file_model = submit_mock.await_args.args[0]
        assert file_model.creation_time == datetime(2024, 1, 1, tzinfo=UTC)
        assert file_model.modification_time == datetime(2024, 1, 1, 22, tzinfo=UTC)
        assert file_model.security_info.owner == "alice" and file_model.security_info.mode == 0o100644

    @pytest.mark.parametrize("field", ["creation_time", "access_time", "modification_time"])
    def test_naive_original_time_rejected(self, client, upload_storage, submit_mock, field):
        response = _post_file(client, _metadata(**{field: "2024-01-01T00:00:00"}))
        assert response.status_code == 400
        upload_storage.upload_uploadfile.assert_not_called()

    def test_invalid_security_info_rejected(self, client, upload_storage, submit_mock):
        response = _post_file(client, _metadata(security_info={"owner": "a", "unexpected": True}))
        assert response.status_code == 400
        upload_storage.upload_uploadfile.assert_not_called()


class TestUploadSource:
    @pytest.fixture
    def issues(self, monkeypatch):
        from common import data_issues

        calls = []
        monkeypatch.setattr(data_issues, "logger", type("L", (), {"warning": lambda self, e, **kw: calls.append(kw)})())
        return calls

    @pytest.mark.parametrize("extra", [{}, {"source": None}])
    def test_missing_source_stored_as_unknown_and_logged(self, client, upload_storage, submit_mock, issues, extra):
        response = _post_file(client, _metadata(**extra))
        assert response.status_code == 200
        assert submit_mock.await_args.args[0].source == "unknown://unknown"
        assert any(c["kind"] == "source_defaulted" and c["field"] == "files.source" for c in issues)

    def test_given_source_kept(self, client, upload_storage, submit_mock, issues):
        response = _post_file(client, _metadata(source="host://WS01"))
        assert response.status_code == 200
        assert submit_mock.await_args.args[0].source == "host://WS01"
        assert not any(c["kind"] == "source_defaulted" for c in issues)

    @pytest.mark.parametrize("source", ["", "   "])
    def test_blank_source_rejected(self, client, upload_storage, submit_mock, source):
        response = _post_file(client, _metadata(source=source))
        assert response.status_code == 400
        upload_storage.upload_uploadfile.assert_not_called()


@pytest.mark.parametrize("path", ["/files", "/containers"])
def test_an_upload_is_refused_before_its_body_is_read(test_client, monkeypatch, path):
    """Unauthenticated (or not allowed to upload): nothing is parsed or spooled to disk."""
    from auth_helpers import make_principal, signed_in_as
    from common.auth.permissions import Permission
    from starlette.formparsers import MultiPartParser

    parsed = []
    monkeypatch.setattr(MultiPartParser, "parse", lambda self: parsed.append(self))
    files = {"file": ("big.bin", b"x" * 1024)}
    with signed_in_as(None):
        assert test_client.post(path, files=files).status_code == 401
    with signed_in_as(make_principal(Permission.FILES_LIST)):
        response = test_client.post(path, files=files)
    assert response.status_code == 403 and "files:Upload" in response.json()["detail"]
    assert parsed == []


STATUS_PATH = "/containers/00000000-0000-0000-0000-0000000000c1/status"


@pytest.fixture
def switches(monkeypatch):
    """Set the two container switches: switches(api=..., mounted=...)."""

    def set_switches(*, api: bool, mounted: bool):
        monkeypatch.setattr(main, "container_upload_api_enabled", lambda: api)
        monkeypatch.setattr(main, "mounted_containers_enabled", lambda: mounted)

    return set_switches


class TestWithoutContainerUploadApi:
    """ENABLE_CONTAINER_UPLOAD_API=false: POST /containers answers 404; the mounted folder's routes stay."""

    @pytest.fixture(autouse=True)
    def api_off(self, switches):
        switches(api=False, mounted=True)

    def test_a_container_submission_is_not_found(self, client, imports):
        response = _post_container(client)
        assert response.status_code == 404
        assert "ENABLE_CONTAINER_UPLOAD_API" in response.json()["detail"]
        assert imports.submitted == [] and imports.storage.upload_uploadfile.await_count == 0

    def test_the_body_is_not_read(self, test_client, monkeypatch):
        from auth_helpers import make_principal, signed_in_as
        from common.auth.permissions import Permission
        from starlette.formparsers import MultiPartParser

        parsed = []
        monkeypatch.setattr(MultiPartParser, "parse", lambda self: parsed.append(self))
        with signed_in_as(make_principal(Permission.FILES_UPLOAD)):
            response = test_client.post("/containers", files={"file": ("big.bin", b"x" * 1024)})
        assert response.status_code == 404 and "ENABLE_CONTAINER_UPLOAD_API" in response.json()["detail"]
        assert parsed == []

    def test_files_are_still_uploaded(self, client, upload_storage, submit_mock):
        assert _post_file(client, _metadata()).status_code == 200


class TestWithoutMountedContainers:
    """ENABLE_MOUNTED_CONTAINERS=false (no folder watcher): uploads to the API stay."""

    @pytest.fixture(autouse=True)
    def mounted_off(self, switches):
        switches(api=True, mounted=False)

    def test_a_container_is_still_submitted(self, client, imports):
        assert _post_container(client).status_code == 200
        assert len(imports.submitted) == 1


class TestWithoutEitherWay:
    def test_a_container_status_is_not_found(self, client, switches):
        switches(api=False, mounted=False)
        response = client.get(STATUS_PATH)
        assert response.status_code == 404
        detail = response.json()["detail"]
        assert "ENABLE_CONTAINER_UPLOAD_API" in detail and "ENABLE_MOUNTED_CONTAINERS" in detail

    @pytest.mark.parametrize(("api", "mounted"), [(True, False), (False, True)])
    def test_a_container_status_is_served_while_either_is_on(self, client, switches, monkeypatch, api, mounted):
        switches(api=api, mounted=mounted)
        status = TestContainerStatus.STATUS | {"processing_started_at": None}
        monkeypatch.setattr(main.containers, "container_status", lambda cid: status)
        response = client.get(STATUS_PATH)
        assert response.status_code == 200 and response.json()["status"] == "extracting"
