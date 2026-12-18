"""nemesis_cli.submit HTTP behavior: streamed uploads, retries with backoff, and timeouts (no network; httpx transports)."""

import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import httpx
import pytest
from nemesis_cli import submit
from nemesis_cli.submit import (
    SubmissionRefused,
    UploadRefused,
    create_http_client,
    upload_file,
    validate_auth,
    validate_project,
)

HOST = "nemesis:7443"
PROJECT_ID = UUID("6d4f2c1e-8b3a-4f5d-9e7c-1a2b3c4d5e6f")


class RecordingTransport(httpx.BaseTransport):
    """Consumes each request body chunk by chunk (like a socket write) and answers with scripted responses.

    ``responses`` items are a status code, or an exception instance to raise instead of answering.
    """

    def __init__(self, responses):
        self.responses = list(responses)
        self.requests: list[dict] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        stream = request.stream
        total = 0
        max_chunk = 0
        head = b""
        for chunk in stream:
            total += len(chunk)
            max_chunk = max(max_chunk, len(chunk))
            if len(head) < 4096:
                head += chunk[: 4096 - len(head)]
        self.requests.append(
            {
                "stream": stream,
                "total": total,
                "max_chunk": max_chunk,
                "content_length": request.headers.get("content-length"),
                "head": head,
                "url": str(request.url),
                "authorization": request.headers.get("authorization"),
                "timeout": request.extensions.get("timeout"),
            }
        )
        item = self.responses.pop(0) if self.responses else 200
        if isinstance(item, Exception):
            raise item
        if isinstance(item, tuple):  # (status, the server's JSON answer, or raw bytes for a non-JSON body)
            if isinstance(item[1], bytes):
                return httpx.Response(item[0], content=item[1])
            return httpx.Response(item[0], json=item[1])
        return httpx.Response(item, json={"object_id": "x"} if item == 200 else {"detail": "nope"})


@pytest.fixture
def no_sleep():
    with patch.object(submit, "_backoff_sleep") as sleep:
        yield sleep


@pytest.fixture
def small_file(tmp_path) -> Path:
    path = tmp_path / "small.bin"
    path.write_bytes(b"hello nemesis")
    return path


def _upload(path: Path, transport: httpx.BaseTransport, **kwargs):
    with create_http_client(transport=transport) as client:
        kwargs.setdefault("token", None)
        kwargs.setdefault("project_id", PROJECT_ID)
        return upload_file(path, HOST, client, **kwargs)


# --- streaming ---


def test_large_file_is_streamed_not_buffered(tmp_path, no_sleep):
    size = 8 * 1024 * 1024 + 123
    path = tmp_path / "large.bin"
    with path.open("wb") as f:
        f.write(os.urandom(size))
    transport = RecordingTransport([200])

    assert _upload(path, transport) == (True, None, size)

    sent = transport.requests[0]
    # The body is an iterator over chunks read from disk, not a bytes object holding the whole file
    assert not isinstance(sent["stream"], (bytes, bytearray))
    assert not hasattr(sent["stream"], "_content")
    # Read from disk in UPLOAD_CHUNK_SIZE pieces, not httpx's 64 KiB
    assert sent["max_chunk"] == submit.UPLOAD_CHUNK_SIZE
    assert sent["total"] > size
    # The length is known up front (from the file size), so no chunked transfer encoding is needed
    assert int(sent["content_length"]) == sent["total"]
    assert sent["url"] == f"https://{HOST}/api/files"


class BodyTransport(httpx.BaseTransport):
    """Keeps every body chunk so the upload can be checked byte for byte."""

    def __init__(self):
        self.chunks: list[bytes] = []
        self.content_length = None

    def handle_request(self, request):
        self.content_length = int(request.headers["content-length"])
        self.chunks = list(request.stream)
        return httpx.Response(200, request=request)


@pytest.mark.parametrize("chunk_size", [1, 1000, 64 * 1024, 4 * 1024 * 1024])
def test_chunk_size_keeps_the_body_intact(tmp_path, no_sleep, chunk_size):
    data = os.urandom(300_001)
    path = tmp_path / "f.bin"
    path.write_bytes(data)
    transport = BodyTransport()

    with create_http_client(transport=transport) as client:
        assert upload_file(path, HOST, client, None, PROJECT_ID, chunk_size=chunk_size) == (True, None, len(data))

    body = b"".join(transport.chunks)
    assert len(body) == transport.content_length
    assert body.count(data) == 1
    # Reads are never smaller than httpx's own 64 KiB, nor larger than the chosen chunk or what's left
    file_chunks = [c for c in transport.chunks if len(c) > 1024]
    assert max(len(c) for c in file_chunks) == min(max(chunk_size, 64 * 1024), len(data))


def test_retry_rereads_the_file_from_the_start_with_large_chunks(tmp_path, no_sleep):
    data = os.urandom(3 * submit.UPLOAD_CHUNK_SIZE + 7)
    path = tmp_path / "f.bin"
    path.write_bytes(data)
    transport = RecordingTransport([503, 200])

    assert _upload(path, transport) == (True, None, len(data))
    assert [r["total"] for r in transport.requests][0] == transport.requests[1]["total"]
    assert all(int(r["content_length"]) == r["total"] for r in transport.requests)


def test_chunked_file_passes_through_seek_tell_and_eof(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"abcdef")
    with path.open("rb") as f:
        wrapped = submit._ChunkedFile(f, 4)
        assert wrapped.read(1) == b"abcd"
        assert wrapped.tell() == 4
        assert wrapped.read(1) == b"ef"
        assert wrapped.read(1) == b""
        assert wrapped.seek(1) == 1
        assert wrapped.read() == b"bcdef"
        assert os.fstat(wrapped.fileno()).st_size == 6


def test_multipart_carries_file_and_metadata(small_file, no_sleep):
    transport = RecordingTransport([200])
    assert _upload(small_file, transport, token="nem_abc_secret", agent_id="agent")[0] is True
    sent = transport.requests[0]
    assert b'name="file"; filename="small.bin"' in sent["head"]
    assert b'name="metadata"' in sent["head"]
    assert f'"project_id": "{PROJECT_ID}"'.encode() in sent["head"]
    assert b"hello nemesis" in sent["head"]
    assert sent["authorization"] == "Bearer nem_abc_secret"


def test_upload_without_a_token_sends_no_authorization(small_file, no_sleep):
    transport = RecordingTransport([200])
    assert _upload(small_file, transport, token=None)[0] is True
    assert transport.requests[0]["authorization"] is None


PROJECT_REFUSAL = "Project 'other' does not exist or you are not assigned to it. A manager creates projects."


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ((403, {"detail": PROJECT_REFUSAL}), PROJECT_REFUSAL),
        ((403, {"detail": "Missing permission: files:Upload"}), "Missing permission: files:Upload"),
        ((409, {"detail": "Project 'old' has ended and takes no new data"}), "has ended"),
        ((401, {"detail": "Authentication required"}), "the token was not accepted (wrong, expired or revoked)"),
    ],
)
def test_refused_upload_reports_the_reason_and_is_not_retried(small_file, no_sleep, answer, expected):
    transport = RecordingTransport([answer, 200])
    success, error, sent = _upload(small_file, transport, token="nem_abc_secret")
    assert (success, sent) == (False, 0)
    assert f"HTTP {answer[0]}" in error and expected in error
    # Refused, not broken: asked once, never slept for a retry
    assert len(transport.requests) == 1
    no_sleep.assert_not_called()


def test_refusal_without_a_reason_reports_the_status(small_file, no_sleep):
    transport = RecordingTransport([(403, ["not", "an", "object"])])
    success, error, _ = _upload(small_file, transport, token="nem_abc_secret")
    assert success is False and "HTTP 403" in error


def test_container_uses_containers_endpoint(small_file, no_sleep):
    transport = RecordingTransport([200])
    assert _upload(small_file, transport, container=True)[0] is True
    assert transport.requests[0]["url"] == f"https://{HOST}/api/containers"


def test_uploads_use_client_timeouts(small_file, no_sleep):
    transport = RecordingTransport([200])
    with create_http_client(transport=transport, timeout=httpx.Timeout(7.0, connect=2.0)) as client:
        assert upload_file(small_file, HOST, client, None, PROJECT_ID)[0] is True
    timeout = transport.requests[0]["timeout"]
    assert timeout["connect"] == 2.0
    assert timeout["read"] == 7.0


# --- retries ---


def test_retry_on_503_then_success_resends_whole_file(small_file, no_sleep):
    transport = RecordingTransport([503, 503, 200])
    assert _upload(small_file, transport) == (True, None, small_file.stat().st_size)
    assert len(transport.requests) == 3
    # The file is reopened per try, so every try sends the full body
    assert len({r["total"] for r in transport.requests}) == 1
    assert all(b"hello nemesis" in r["head"] for r in transport.requests)
    # Exponential backoff: 1s, 2s
    assert [c.args[0] for c in no_sleep.call_args_list] == [1.0, 2.0]


def test_retry_on_429(small_file, no_sleep):
    transport = RecordingTransport([429, 200])
    assert _upload(small_file, transport)[0] is True
    assert len(transport.requests) == 2


def test_429_is_logged_as_info_and_slows_later_uploads_on_the_client(small_file, no_sleep):
    transport = RecordingTransport([429, 200, 429, 200, 200])
    with create_http_client(transport=transport) as client, patch.object(submit, "logger") as mock_logger:
        assert upload_file(small_file, HOST, client, None, PROJECT_ID)[0] is True
        message = mock_logger.info.call_args.args[0]
        assert message.startswith("HTTP 429 Too Many Requests") and "rate limit" in message
        assert "uploads now wait 0.05s each" in message
        # Retry-After's wait, then the throttle's before the retry
        assert [c.args[0] for c in no_sleep.call_args_list] == [1.0, submit.THROTTLE_STEP]
        no_sleep.reset_mock()
        assert upload_file(small_file, HOST, client, None, PROJECT_ID)[0] is True
        assert upload_file(small_file, HOST, client, None, PROJECT_ID)[0] is True
        step = submit.THROTTLE_STEP
        assert [round(c.args[0], 2) for c in no_sleep.call_args_list] == [step, 1.0, 2 * step, 2 * step]
    with create_http_client(transport=RecordingTransport([200])) as other:
        no_sleep.reset_mock()
        assert upload_file(small_file, HOST, other, None, PROJECT_ID)[0] is True
        assert no_sleep.call_count == 0  # another client isn't slowed


def test_the_throttle_is_capped():
    throttle = submit._Throttle()
    for _ in range(100):
        throttle.slow_down()
    assert throttle.delay == submit.THROTTLE_MAX_DELAY


def test_retry_after_header_is_honoured_but_capped(no_sleep):
    assert submit._retry_delay(0, httpx.Response(429, headers={"Retry-After": "5"})) == 5.0
    assert submit._retry_delay(0, httpx.Response(429, headers={"Retry-After": "9999"})) == submit.RETRY_MAX_DELAY
    assert submit._retry_delay(0, httpx.Response(503, headers={"Retry-After": "soon"})) == 1.0
    assert submit._retry_delay(20) == submit.RETRY_MAX_DELAY


def test_retry_on_connection_error_then_success(small_file, no_sleep):
    transport = RecordingTransport([httpx.ConnectError("refused"), httpx.RemoteProtocolError("reset"), 200])
    assert _upload(small_file, transport)[0] is True
    assert len(transport.requests) == 3


def test_retries_are_bounded(small_file, no_sleep):
    transport = RecordingTransport([500] * 10)
    success, error, size = _upload(small_file, transport, max_attempts=3)
    assert (success, size) == (False, 0)
    assert "HTTP 500" in error
    assert len(transport.requests) == 3
    assert no_sleep.call_count == 2


def test_connection_errors_bounded(small_file, no_sleep):
    transport = RecordingTransport([httpx.ConnectError("refused")] * 10)
    success, error, _ = _upload(small_file, transport, max_attempts=3)
    assert success is False
    assert "after 3 attempts" in error
    assert len(transport.requests) == 3


@pytest.mark.parametrize("status", [400, 401, 403, 404, 413, 422])
def test_no_retry_on_4xx(small_file, no_sleep, status):
    transport = RecordingTransport([status, 200])
    success, error, size = _upload(small_file, transport)
    assert (success, size) == (False, 0)
    assert f"HTTP {status}" in error
    assert len(transport.requests) == 1
    no_sleep.assert_not_called()


def test_tls_error_not_retried(small_file, no_sleep):
    import ssl

    try:
        raise ssl.SSLCertVerificationError("certificate verify failed")
    except ssl.SSLError as cause:
        err = httpx.ConnectError("handshake failed")
        err.__cause__ = cause
    transport = RecordingTransport([err, 200])
    success, error, _ = _upload(small_file, transport)
    assert success is False
    assert "--ignore-cert-errors" in error
    assert len(transport.requests) == 1


# --- timeouts ---


def test_read_timeout_fails_cleanly_without_retry(small_file, no_sleep):
    transport = RecordingTransport([httpx.ReadTimeout("timed out"), 200])
    success, error, size = _upload(small_file, transport)
    assert (success, size) == (False, 0)
    assert "timed out" in error.lower()
    assert len(transport.requests) == 1


def test_connect_timeout_is_retried(small_file, no_sleep):
    transport = RecordingTransport([httpx.ConnectTimeout("timed out"), 200])
    assert _upload(small_file, transport)[0] is True
    assert len(transport.requests) == 2


# --- local file errors ---


def test_missing_file(tmp_path, no_sleep):
    transport = RecordingTransport([200])
    success, _error, _ = _upload(tmp_path / "gone.bin", transport)
    assert success is False
    assert transport.requests == []


def test_file_deleted_between_tries(small_file, no_sleep):
    class DeletingTransport(RecordingTransport):
        def handle_request(self, request):
            response = super().handle_request(request)
            small_file.unlink(missing_ok=True)
            return response

    transport = DeletingTransport([503, 200])
    success, error, _ = _upload(small_file, transport)
    assert success is False
    assert "File not found" in error
    assert len(transport.requests) == 1


# --- validate_auth against a real (local, hanging) HTTP server ---


class _SlowHandler(BaseHTTPRequestHandler):
    release = threading.Event()

    def do_GET(self):  # noqa: N802
        self.release.wait(5)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def hanging_server():
    _SlowHandler.release = threading.Event()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    _SlowHandler.release.set()
    server.shutdown()
    server.server_close()


def test_validate_auth_times_out(hanging_server):
    port = hanging_server.server_address[1]

    # validate_auth always uses https://; route it to the plain-HTTP test server
    class HttpTransport(httpx.HTTPTransport):
        def handle_request(self, request):
            request.url = request.url.copy_with(scheme="http", host="127.0.0.1", port=port)
            return super().handle_request(request)

    with (
        httpx.Client(transport=HttpTransport()) as client,
        patch.object(submit, "logger") as mock_logger,
    ):
        assert validate_auth(client, HOST, "nem_abc_secret", timeout=httpx.Timeout(0.3)) is False
    assert "Timed out" in mock_logger.error.call_args.args[0]


def test_validate_auth_has_default_timeout():
    transport = RecordingTransport([200])
    with create_http_client(transport=transport) as client:
        assert validate_auth(client, HOST) is True
    timeout = transport.requests[0]["timeout"]
    assert timeout["connect"] == submit.AUTH_CHECK_TIMEOUT.connect
    assert timeout["read"] == submit.AUTH_CHECK_TIMEOUT.read
    assert all(v is not None for v in timeout.values())


@pytest.mark.parametrize(("status", "expected"), [(200, True), (500, False)])
def test_validate_auth_status(status, expected):
    with create_http_client(transport=RecordingTransport([status])) as client, patch.object(submit, "logger"):
        assert validate_auth(client, HOST, "nem_abc_secret") is expected


def test_validate_auth_server_error_shows_the_reason():
    transport = RecordingTransport([(502, b"<html><body>Bad Gateway</body></html>")])
    with create_http_client(transport=transport) as client, patch.object(submit, "logger") as mock_logger:
        assert validate_auth(client, HOST, "nem_abc_secret") is False
    assert "HTTP 502: <html><body>Bad Gateway</body></html>" in mock_logger.error.call_args.args[0]


def test_validate_auth_refused_permission_stops_the_run():
    transport = RecordingTransport([(403, {"detail": "Missing permission: files:upload"})])
    with create_http_client(transport=transport) as client, pytest.raises(SubmissionRefused, match="files:upload"):
        validate_auth(client, HOST, "nem_abc_secret")


def test_validate_auth_asks_who_the_token_is(no_sleep):
    transport = RecordingTransport([200])
    with create_http_client(transport=transport) as client:
        assert validate_auth(client, HOST, "nem_abc_secret") is True
    # /auth/me answers any authenticated caller, whatever their role
    assert transport.requests[0]["url"] == f"https://{HOST}/api/auth/me"
    assert transport.requests[0]["authorization"] == "Bearer nem_abc_secret"


def test_validate_auth_explains_a_refused_token():
    with (
        create_http_client(transport=RecordingTransport([401])) as client,
        pytest.raises(SubmissionRefused) as refused,
    ):
        validate_auth(client, HOST, "nem_wrong")
    message = str(refused.value)
    assert "the token was not accepted (wrong, expired or revoked)" in message
    assert "NEMESIS_API_TOKEN" in message and "nem_wrong" not in message


# --- validate_project ---

PROJ_ID = UUID("11111111-1111-4111-8111-111111111111")
PROJ = {"id": str(PROJ_ID), "name": "proj", "phase": "active", "permissions": ["files:Upload"]}
BETA = {
    "id": "22222222-2222-4222-8222-222222222222",
    "name": "beta",
    "phase": "active",
    "permissions": ["files:Upload"],
}
OLD = {
    "id": "33333333-3333-4333-8333-333333333333",
    "name": "old",
    "phase": "retention",
    "permissions": ["files:Upload"],
}
# Listed (the account works in it) but no upload there
SEEN = {"id": "44444444-4444-4444-8444-444444444444", "name": "seen", "phase": "active", "permissions": ["files:List"]}
PROJECTS = (200, [PROJ, BETA, OLD, SEEN])


def test_validate_project_looks_a_name_up_and_returns_its_id():
    transport = RecordingTransport([(200, [PROJ])])
    with create_http_client(transport=transport) as client:
        assert validate_project(client, HOST, "nem_abc_secret", "proj") == PROJ_ID
    assert transport.requests[0]["url"] == f"https://{HOST}/api/projects?name=proj"
    assert transport.requests[0]["authorization"] == "Bearer nem_abc_secret"


def test_validate_project_names_are_case_insensitive_and_quoted():
    transport = RecordingTransport([(200, [PROJ])])
    with create_http_client(transport=transport) as client:
        assert validate_project(client, HOST, "nem_abc_secret", "PROJ") == PROJ_ID
    transport = RecordingTransport([(200, [])])
    with create_http_client(transport=transport) as client, pytest.raises(SubmissionRefused):
        validate_project(client, HOST, "nem_abc_secret", "a b&c")
    assert transport.requests[0]["url"] == f"https://{HOST}/api/projects?name=a%20b%26c"


def test_validate_project_takes_an_id():
    transport = RecordingTransport([PROJECTS])
    with create_http_client(transport=transport) as client:
        assert validate_project(client, HOST, "nem_abc_secret", str(PROJ_ID).upper()) == PROJ_ID
    assert transport.requests[0]["url"] == f"https://{HOST}/api/projects"


def test_validate_project_refuses_an_unknown_name_and_lists_the_active_ones():
    transport = RecordingTransport([(200, []), PROJECTS])
    with (
        create_http_client(transport=transport) as client,
        pytest.raises(SubmissionRefused) as refused,
    ):
        validate_project(client, HOST, "nem_abc_secret", "nope")
    message = str(refused.value)
    assert "Project 'nope' does not exist or these credentials can't reach it" in message
    assert "beta, proj" in message and "old" not in message and "seen" not in message
    assert "Settings > Projects" in message
    assert transport.requests[1]["url"] == f"https://{HOST}/api/projects"


def test_validate_project_refuses_an_unknown_id():
    unknown = "55555555-5555-4555-8555-555555555555"
    transport = RecordingTransport([PROJECTS])
    with (
        create_http_client(transport=transport) as client,
        pytest.raises(SubmissionRefused, match=f"Project '{unknown}' does not exist") as refused,
    ):
        validate_project(client, HOST, "nem_abc_secret", unknown)
    assert "beta, proj" in str(refused.value)
    assert len(transport.requests) == 1


def test_validate_project_without_any_active_project():
    with (
        create_http_client(transport=RecordingTransport([(200, []), (200, [])])) as client,
        pytest.raises(SubmissionRefused, match="reaches no active project"),
    ):
        validate_project(client, HOST, "nem_abc_secret", "proj")


@pytest.mark.parametrize(
    "phase", ["retention", "expunging_raw", "raw_expunged", "expunging_retained", "expunged", None]
)
def test_validate_project_refuses_a_project_that_is_not_active(phase):
    projects = (200, [OLD | {"phase": phase}])
    with (
        create_http_client(transport=RecordingTransport([projects])) as client,
        pytest.raises(SubmissionRefused, match="'old' has ended and takes no new data") as refused,
    ):
        validate_project(client, HOST, "nem_abc_secret", "old")
    assert "Settings > Projects" in str(refused.value)


def test_validate_project_lists_only_active_projects_as_reachable():
    with (
        create_http_client(transport=RecordingTransport([(200, []), (200, [OLD])])) as client,
        pytest.raises(SubmissionRefused, match="reaches no active project"),
    ):
        validate_project(client, HOST, "nem_abc_secret", "proj")


def test_validate_project_refuses_a_project_the_token_may_not_upload_to():
    with (
        create_http_client(transport=RecordingTransport([(200, [SEEN])])) as client,
        pytest.raises(SubmissionRefused, match="needs files:Upload there"),
    ):
        validate_project(client, HOST, "nem_abc_secret", "seen")


def test_validate_project_refused_token():
    with (
        create_http_client(transport=RecordingTransport([401])) as client,
        pytest.raises(SubmissionRefused, match="token was not accepted"),
    ):
        validate_project(client, HOST, "nem_abc_secret", "proj")


@pytest.mark.parametrize(
    "answer",
    [
        500,
        (200, {"not": "a list"}),
        (200, [{"name": "proj"}]),
        (200, [PROJ | {"id": "not-a-uuid"}]),
        (200, b"not json"),
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("slow"),
    ],
)
def test_validate_project_without_a_usable_answer(answer):
    with (
        create_http_client(transport=RecordingTransport([answer])) as client,
        patch.object(submit, "logger") as mock_logger,
    ):
        assert validate_project(client, HOST, "nem_abc_secret", "proj") is None
    mock_logger.error.assert_called_once()
    mock_logger.exception.assert_not_called()


# --- end to end through submit_files ---


def _client_factory(transport):
    real_create = submit.create_http_client

    def create(**kwargs):
        return real_create(transport=transport, **kwargs)

    return create


def _files(tmp_path, count):
    files = []
    for i in range(count):
        path = tmp_path / f"f{i}.txt"
        path.write_text(f"file {i}")
        files.append(path)
    return files


def test_submit_files_stops_before_uploading_to_a_missing_project(tmp_path, no_sleep):
    transport = RecordingTransport([200, (200, []), PROJECTS])
    with (
        patch.object(submit, "create_http_client", side_effect=_client_factory(transport)),
        pytest.raises(SubmissionRefused, match="'nope' does not exist"),
    ):
        submit.submit_files(_files(tmp_path, 3), host=HOST, workers=2, token="nem_abc_secret", project="nope")
    assert len(transport.requests) == 3  # no upload tried


def test_submit_files_returns_false_when_the_project_check_gets_no_answer(tmp_path, no_sleep):
    transport = RecordingTransport([200, 503])
    with patch.object(submit, "create_http_client", side_effect=_client_factory(transport)):
        assert submit.submit_files(_files(tmp_path, 2), host=HOST, token="nem_abc_secret", project="proj") is False
    assert len(transport.requests) == 2


@pytest.mark.parametrize(
    ("refusal", "expected"),
    [
        ((409, {"detail": "Project 'proj' has ended and takes no new data"}), "has ended"),
        ((403, {"detail": "Project 'proj' does not exist or you are not assigned to it."}), "not assigned"),
        (401, "token was not accepted"),
    ],
)
def test_submit_files_stops_at_the_first_refused_upload(tmp_path, no_sleep, refusal, expected):
    transport = RecordingTransport([200, (200, [PROJ]), 200, refusal, 200, 200])
    with (
        patch.object(submit, "create_http_client", side_effect=_client_factory(transport)),
        pytest.raises(SubmissionRefused) as refused,
    ):
        submit.submit_files(_files(tmp_path, 4), host=HOST, workers=1, token="nem_abc_secret", project="proj")
    assert expected in str(refused.value)
    assert "(2 not attempted)" in str(refused.value)
    # checks + 2 uploads; the last 2 files were never sent
    assert len(transport.requests) == 4


def test_submit_files_keeps_going_after_an_ordinary_failure(tmp_path, no_sleep):
    transport = RecordingTransport([200, (200, [PROJ]), (413, {"detail": "File too large"}), 200])
    with patch.object(submit, "create_http_client", side_effect=_client_factory(transport)):
        assert submit.submit_files(_files(tmp_path, 2), host=HOST, workers=1, project="proj") is False
    assert len(transport.requests) == 4


# --- error messages carry the server's reason ---


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ((400, {"detail": "Invalid metadata: path is required"}), "HTTP 400: Invalid metadata: path is required"),
        (
            (422, {"detail": [{"msg": "Field required", "loc": ["metadata"]}, {"msg": "Bad value"}]}),
            "HTTP 422: Field required; Bad value",
        ),
        ((502, b"<html>\n<body>Bad Gateway</body>\n</html>"), "HTTP 502: <html> <body>Bad Gateway</body> </html>"),
        ((500, {"error": "no detail key"}), "HTTP 500"),
    ],
)
def test_upload_error_shows_the_server_reason(small_file, no_sleep, answer, expected):
    success, error, _ = _upload(small_file, RecordingTransport([answer] * 5), max_attempts=1)
    assert success is False
    assert error.endswith(expected)
    assert "Response body" not in error and "****" not in error
    assert not isinstance(error, UploadRefused)


def test_long_non_json_body_is_cut_short(small_file, no_sleep):
    body = b"x" * 1000
    _, error, _ = _upload(small_file, RecordingTransport([(400, body)]))
    assert error.endswith("x" * 200 + "...")


@pytest.mark.parametrize("status", [401, 403, 409])
def test_refused_upload_is_marked_as_refused(small_file, no_sleep, status):
    _, error, _ = _upload(small_file, RecordingTransport([(status, {"detail": "no"})]))
    assert isinstance(error, UploadRefused)


def test_container_upload_refused_while_the_container_upload_api_is_off(small_file, no_sleep):
    detail = "Container uploads to the API are not enabled in this deployment (ENABLE_CONTAINER_UPLOAD_API)"
    transport = RecordingTransport([(404, {"detail": detail})])
    success, error, _ = _upload(small_file, transport, container=True)
    assert success is False and isinstance(error, UploadRefused)
    assert error.endswith(f"HTTP 404: {detail}")
    assert transport.requests[0]["url"] == f"https://{HOST}/api/containers"


def test_a_file_upload_not_found_is_not_refused(small_file, no_sleep):
    _, error, _ = _upload(small_file, RecordingTransport([(404, {"detail": "nope"})]))
    assert not isinstance(error, UploadRefused)


def test_submit_files_end_to_end(tmp_path, no_sleep):
    files = []
    for i in range(3):
        path = tmp_path / f"f{i}.txt"
        path.write_text(f"file {i}")
        files.append(path)
    transport = RecordingTransport([200, (200, [PROJ]), 200, 503, 200, 200, 200])
    with patch.object(submit, "create_http_client", side_effect=_client_factory(transport)):
        assert (
            submit.submit_files(files, host="https://nemesis:7443/", workers=1, token="nem_abc_secret", project="proj")
            is True
        )
    # 1 auth check + 1 project check + 3 uploads + 1 retry
    assert len(transport.requests) == 6
    assert transport.requests[0]["url"] == f"https://{HOST}/api/auth/me"
    assert transport.requests[1]["url"] == f"https://{HOST}/api/projects?name=proj"
    assert {r["authorization"] for r in transport.requests} == {"Bearer nem_abc_secret"}
    # Uploads name the project by the id the lookup answered
    assert all(f'"project_id": "{PROJ_ID}"'.encode() in r["head"] for r in transport.requests[2:])
