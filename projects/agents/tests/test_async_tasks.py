"""Agent tasks run as coroutines on the app loop: async storage, `await agent.run`, async workflow activities."""

import asyncio
import inspect
import threading
import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest
from agents import task_io
from agents.agent_manager import AgentManager
from agents.base_agent import BaseAgent
from agents.model_manager import ModelManager
from agents.tasks import credential_analyzer, summarizer, translate, validate
from pydantic_ai.models.test import TestModel

P1 = uuid.UUID("00000000-0000-0000-0000-0000000000a1")


class _FakeCursor:
    def __init__(self, row=None):
        self.row = row
        self.executed: list[tuple] = []

    async def execute(self, query, params=None):
        self.executed.append((query, params))
        return self

    async def fetchone(self):
        return self.row

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeConnection:
    """Stands in for psycopg.AsyncConnection: `async with await connect(...)`, execute(), cursor()."""

    def __init__(self, row=None):
        self.cur = _FakeCursor(row)

    async def execute(self, query, params=None):
        return await self.cur.execute(query, params)

    def cursor(self):
        return self.cur

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


@pytest.fixture
def fake_db(monkeypatch):
    conn = _FakeConnection()
    monkeypatch.setattr(task_io.psycopg.AsyncConnection, "connect", AsyncMock(return_value=conn))
    return conn


def _storage(download=b"some text", upload_id=None):
    storage = MagicMock()
    storage.download_bytes = AsyncMock(return_value=download)
    storage.upload = AsyncMock(return_value=upload_id or uuid.uuid4())
    return storage


# --- task_io ---


def test_read_text_content_falls_back_to_the_extracted_text_transform(monkeypatch, fake_db):
    transform_id = uuid.uuid4()
    fake_db.cur.row = (transform_id,)
    monkeypatch.setattr(task_io, "get_file_enriched", lambda _id: MagicMock(is_plaintext=False, project_id=P1))
    storage = _storage(b"extracted")

    text = asyncio.run(task_io.read_text_content(storage, "dsn", uuid.uuid4()))

    assert text == "extracted"
    storage.download_bytes.assert_awaited_once()
    assert storage.download_bytes.await_args.args == (transform_id,)
    assert storage.download_bytes.await_args.kwargs["project_id"] == P1


def test_read_text_content_is_empty_without_text(monkeypatch, fake_db):
    monkeypatch.setattr(task_io, "get_file_enriched", lambda _id: MagicMock(is_plaintext=False))
    storage = _storage()
    assert asyncio.run(task_io.read_text_content(storage, "dsn", uuid.uuid4())) == ""
    storage.download_bytes.assert_not_awaited()


def test_read_text_content_is_empty_when_the_lookup_fails(monkeypatch):
    def boom(_id):
        raise ValueError("no such file")

    monkeypatch.setattr(task_io, "get_file_enriched", boom)
    assert asyncio.run(task_io.read_text_content(_storage(), "dsn", uuid.uuid4())) == ""


def test_store_markdown_transform_uploads_bytes_and_records_the_transform(fake_db):
    object_id, transform_id = uuid.uuid4(), uuid.uuid4()
    storage = _storage(upload_id=transform_id)
    fake_db.cur.row = (P1,)

    result = asyncio.run(
        task_io.store_markdown_transform(storage, "dsn", object_id, "text_summary", "# héllo", {"a": 1})
    )

    assert result == transform_id
    storage.upload.assert_awaited_once_with("# héllo".encode(), project_id=P1)
    _, (query, params), *_ = fake_db.cur.executed
    assert "INSERT INTO transforms" in query
    assert params[:3] == (object_id, "text_summary", transform_id)


def test_store_markdown_transform_propagates_upload_failure(fake_db):
    storage = _storage()
    fake_db.cur.row = (P1,)
    storage.upload.side_effect = RuntimeError("s3 down")
    with pytest.raises(RuntimeError, match="s3 down"):
        asyncio.run(task_io.store_markdown_transform(storage, "dsn", uuid.uuid4(), "t", "x", {}))
    assert not any("INSERT" in q for q, _ in fake_db.cur.executed)


def test_store_markdown_transform_refuses_a_file_that_is_not_enriched(fake_db):
    storage = _storage()
    with pytest.raises(LookupError):
        asyncio.run(task_io.store_markdown_transform(storage, "dsn", uuid.uuid4(), "t", "x", {}))
    storage.upload.assert_not_awaited()


# --- tasks ---


def _task(cls, storage):
    task = cls.__new__(cls)
    BaseAgent.__init__(task)
    task.name = cls.__name__
    task.llm_temperature = 0.3
    task.storage = storage
    task.postgres_connection_url = "dsn"
    task.get_prompt = lambda: "system prompt"
    return task


@pytest.fixture
def test_model(monkeypatch):
    model = TestModel()
    monkeypatch.setattr(ModelManager, "get_model", classmethod(lambda cls: model))
    return model


@pytest.mark.parametrize(
    ("module", "cls", "transform_type"),
    [
        (summarizer, summarizer.TextSummarizer, "text_summary"),
        (translate, translate.TextTranslator, "text_translation"),
    ],
)
def test_text_task_runs_async_end_to_end(monkeypatch, test_model, module, cls, transform_type):
    object_id, transform_id = uuid.uuid4(), uuid.uuid4()
    monkeypatch.setattr(module, "read_text_content", AsyncMock(return_value="hello"))
    store = AsyncMock(return_value=transform_id)
    monkeypatch.setattr(module, "store_markdown_transform", store)
    task = _task(cls, _storage())

    assert inspect.iscoroutinefunction(task.execute)
    result = asyncio.run(task.execute(None, {"object_id": str(object_id)}))

    assert result == {"success": True, "transform_id": transform_id}
    args = store.await_args.args
    assert args[2] == object_id and args[3] == transform_type


def test_text_task_without_text_skips_the_llm(monkeypatch, test_model):
    monkeypatch.setattr(summarizer, "read_text_content", AsyncMock(return_value=""))
    store = AsyncMock()
    monkeypatch.setattr(summarizer, "store_markdown_transform", store)
    result = asyncio.run(_task(summarizer.TextSummarizer, _storage()).execute(None, {"object_id": str(uuid.uuid4())}))
    assert result["success"] is False
    store.assert_not_awaited()


def test_text_task_reports_a_storage_failure(monkeypatch, test_model):
    monkeypatch.setattr(summarizer, "read_text_content", AsyncMock(return_value="hello"))
    monkeypatch.setattr(summarizer, "store_markdown_transform", AsyncMock(side_effect=RuntimeError("s3 down")))
    result = asyncio.run(_task(summarizer.TextSummarizer, _storage()).execute(None, {"object_id": str(uuid.uuid4())}))
    assert result == {"success": False, "error": "The summarization failed.", "details": "RuntimeError: s3 down"}


def test_text_task_without_model(monkeypatch):
    monkeypatch.setattr(ModelManager, "get_model", classmethod(lambda cls: None))
    result = asyncio.run(_task(summarizer.TextSummarizer, _storage()).execute(None, {"object_id": str(uuid.uuid4())}))
    assert result["success"] is False


def test_credential_analyzer_uploads_report_and_records_transform_and_finding(monkeypatch, test_model):
    conn = _FakeConnection(row=(P1,))
    monkeypatch.setattr(credential_analyzer.psycopg.AsyncConnection, "connect", AsyncMock(return_value=conn))
    monkeypatch.setattr(credential_analyzer, "read_text_content", AsyncMock(return_value="password=hunter2"))
    storage = _storage()

    result = asyncio.run(
        _task(credential_analyzer.CredentialAnalyzer, storage).execute(None, {"object_id": str(uuid.uuid4())})
    )

    assert result["success"] is True
    storage.upload.assert_awaited_once()
    assert storage.upload.await_args.kwargs["project_id"] == P1
    queries = [q for q, _ in conn.cur.executed if "INSERT" in q]
    assert "INSERT INTO transforms" in queries[0]
    # TestModel fills the credentials list, so a finding is recorded too
    assert result["credentials_found"] == ("INSERT INTO findings" in " ".join(queries))


def test_validate_awaits_the_model(test_model):
    result = asyncio.run(_task(validate.ValidationAgent, _storage()).execute(None, {"summary": "s", "file_path": "p"}))
    assert set(result) >= {"decision", "explanation", "confidence"}


def test_dotnet_analyzer_tools_use_the_run_deps_off_the_loop(monkeypatch, tmp_path):
    from contextlib import asynccontextmanager

    from agents.tasks import dotnet_analyzer

    model = TestModel(call_tools=["list_types"])
    monkeypatch.setattr(ModelManager, "get_model", classmethod(lambda cls: model))
    monkeypatch.setattr(
        dotnet_analyzer,
        "get_file_enriched",
        lambda _id: MagicMock(magic_type="Mono/.Net assembly", file_name="a.dll", project_id=P1),
    )
    store = AsyncMock(return_value=uuid.uuid4())
    monkeypatch.setattr(dotnet_analyzer, "store_markdown_transform", store)

    tool_threads: list[int] = []

    class FakeAssembly:
        def list_types(self):
            tool_threads.append(threading.get_ident())
            return ["A.B"]

    monkeypatch.setattr(dotnet_analyzer.DotnetReversing, "from_file", classmethod(lambda cls, path: FakeAssembly()))
    assembly_file = tmp_path / "a.dll"
    assembly_file.write_bytes(b"MZ")

    @asynccontextmanager
    async def download(_object_id, *, project_id):
        assert project_id == P1
        yield MagicMock(name=str(assembly_file))

    storage = MagicMock()
    storage.download = download
    task = _task(dotnet_analyzer.DotNetAnalyzer, storage)
    task.request_limit, task.total_tokens_limit = 10, 1_000_000

    loop_thread: list[int] = []

    async def run():
        loop_thread.append(threading.get_ident())
        return await task.execute(None, {"object_id": str(uuid.uuid4())})

    result = asyncio.run(run())

    assert result["success"] is True
    assert tool_threads and tool_threads[0] != loop_thread[0]
    store.assert_awaited_once()


def test_dotnet_analyzer_rejects_non_dotnet_files(monkeypatch):
    from agents.tasks import dotnet_analyzer

    monkeypatch.setattr(dotnet_analyzer, "get_file_enriched", lambda _id: MagicMock(magic_type="ASCII text"))
    storage = MagicMock()
    result = asyncio.run(_task(dotnet_analyzer.DotNetAnalyzer, storage).execute(None, {"object_id": str(uuid.uuid4())}))
    assert result == {"success": False, "error": "File is not a .NET assembly"}
    storage.download.assert_not_called()


# --- workflow activity wrapper ---


class _EchoAgent(BaseAgent):
    async def execute(self, ctx, activity_input: dict) -> dict:
        return {"thread": threading.get_ident(), **activity_input}


def _manager() -> AgentManager:
    manager = AgentManager()
    manager.agents = {"echo": _EchoAgent}
    return manager


def test_activity_wrapper_is_async_and_runs_inline_without_app_loop():
    wrapper = _manager().get_wrapper_function("echo")
    assert inspect.iscoroutinefunction(wrapper)
    assert wrapper.__name__ == "echo_wrapper"
    result = asyncio.run(wrapper(None, {"x": 1}))
    assert result == {"thread": threading.get_ident(), "x": 1}


def test_activity_wrapper_runs_the_agent_on_the_app_loop():
    manager = _manager()
    app_loop = asyncio.new_event_loop()
    app_thread = threading.Thread(target=app_loop.run_forever, daemon=True)
    app_thread.start()
    try:
        manager.app_loop = app_loop
        # the Dapr worker awaits the activity on its own loop (here: asyncio.run in this thread)
        result = asyncio.run(manager.get_wrapper_function("echo")(None, {"x": 2}))
        assert result == {"thread": app_thread.ident, "x": 2}
    finally:
        app_loop.call_soon_threadsafe(app_loop.stop)
        app_thread.join(5)
        app_loop.close()


def test_activity_wrapper_propagates_agent_errors():
    class Broken(BaseAgent):
        async def execute(self, ctx, activity_input: dict) -> dict:
            raise RuntimeError("kaput")

    manager = AgentManager()
    manager.agents = {"broken": Broken}
    with pytest.raises(RuntimeError, match="kaput"):
        asyncio.run(manager.get_wrapper_function("broken")(None, {}))


def test_dotnet_agent_is_built_once_per_model_and_prompt():
    from agents.tasks import dotnet_analyzer

    build = dotnet_analyzer.DotNetAnalyzer._build_agent
    model = TestModel()
    agent = build(model, "prompt", 0.3)
    assert build(model, "prompt", 0.3) is agent
    assert build(model, "other prompt", 0.3) is not agent
    assert build(TestModel(), "prompt", 0.3) is not agent
    assert set(agent._function_toolset.tools) >= {"list_types", "decompile_methods", "get_call_flows_to_method"}
