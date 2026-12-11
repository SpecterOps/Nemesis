// @vitest-environment jsdom
// The file page against a stubbed API: the LLM action buttons, transform tabs and text decoding.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch, apiJson } from '@/utils/api';
import { cachedFetch } from '@/utils/fileCache';
import FileViewer from './FileViewer';

vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiFetch: vi.fn(),
  apiJson: vi.fn(),
}));
vi.mock('@/utils/fileCache', () => ({ cachedFetch: vi.fn() }));
vi.mock('@/utils/hasura', () => ({ getHasuraWsClient: vi.fn(() => ({ subscribe: () => () => {} })) }));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [{ llm: true }] }));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => ({ username: 'analyst' }) }));
// What the signed-in user may do: a test removes a permission to see the page without it
const permissions = new Set(['agents:Run']);
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ can: (/** @type {string[]} */ ...names) => names.every((name) => permissions.has(name)) }),
}));
// Polls come fast enough to wait for
vi.mock('./agentRuns.js', async (importOriginal) => ({ ...(await importOriginal()), POLL_MS: 20 }));
// Panels with their own data, or Monaco and sql.js, which jsdom can't run: the editor shows its text as is
vi.mock('./MonacoViewer', () => ({
  default: (/** @type {{content: string}} */ { content }) => <pre data-testid="editor">{content}</pre>,
}));
vi.mock('./FileDetailsSection', () => ({ default: () => null }));
vi.mock('./EnrichmentStatusSection', () => ({ default: () => null }));
vi.mock('./LinkedFilesSection', () => ({ default: () => null }));
vi.mock('./DecompilePanel', () => ({ default: () => null }));
vi.mock('./SQLiteViewer', () => ({ default: () => null }));
vi.mock('./ZipFileViewer', () => ({ default: () => null }));

const OBJECT_ID = '11111111-1111-1111-1111-111111111111';

/** @param {Record<string, unknown>} overrides */
function fileRecord(overrides = {}) {
  return {
    object_id: OBJECT_ID,
    file_name: 'notes.txt',
    path: '/C:/Users/alice/notes.txt',
    mime_type: 'text/plain',
    magic_type: 'ASCII text',
    size: 11,
    is_plaintext: true,
    is_container: false,
    updated_at: '2026-12-01T00:00:00Z',
    enrichments: [],
    transforms: [],
    findingsByObjectId_aggregate: { aggregate: { count: 0 } },
    ...overrides,
  };
}

/** @param {unknown} body */
const json = (body) => new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } });

/**
 * Serve FILE from Hasura and its bytes (and those of any transform, from TRANSFORM_BYTES) from the files API.
 * @param {ReturnType<typeof fileRecord>} file
 * @param {Uint8Array<ArrayBuffer>} bytes
 * @param {Record<string, Uint8Array<ArrayBuffer>>} [transformBytes]
 */
function serve(file, bytes, transformBytes = {}) {
  vi.mocked(apiFetch).mockImplementation(async (url) => {
    if (url === '/hasura/v1/graphql') return json({ data: { files_enriched: [file], derived_transforms: [] } });
    return new Response(null, { status: 404 });
  });
  vi.mocked(cachedFetch).mockImplementation(async (url) => {
    const id = String(url).match(/^\/api\/files\/([^?]+)/)?.[1];
    const body = id === OBJECT_ID ? bytes : id ? transformBytes[id] : undefined;
    return body ? new Response(body) : new Response(null, { status: 404 });
  });
}

function renderFile() {
  return render(
    <MemoryRouter initialEntries={[`/files/${OBJECT_ID}`]}>
      <Routes>
        <Route path="/files/:objectId" element={<FileViewer />} />
      </Routes>
    </MemoryRouter>,
  );
}

const SUMMARIZE = 'Summarize Document Text (via LLM)';

beforeEach(() => {
  sessionStorage.clear();
  permissions.add('agents:Run');
  vi.mocked(apiJson).mockReset();
  // The page logs the failures these tests cause on purpose
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

/** @param {Record<string, unknown>} [overrides] */
const agentRun = (overrides = {}) => ({
  id: 'run-1', agent_name: 'text-summarizer', status: 'queued', error_kind: null, error: null, ...overrides,
});

const httpError = (/** @type {number} */ status, /** @type {string} */ message) => Object.assign(new Error(message), { status });

/**
 * Answer the agents API: the file's runs from RUNS.list (read at each call), and each start with START (an Error to
 * throw, or the answer).
 * @param {{ list: unknown[], start?: unknown }} runs
 */
function serveAgents(runs) {
  vi.mocked(apiJson).mockImplementation(async (path, options) => {
    if (String(path).startsWith('/api/agent-runs')) return { runs: runs.list, limit: 50, offset: 0, has_more: false };
    if (options?.method === 'POST') {
      if (runs.start instanceof Error) throw runs.start;
      return runs.start ?? { run_id: 'run-1', status: 'queued', done: false };
    }
    throw new Error(`unexpected ${path}`);
  });
}

/** The calls the page made to start a run, as [path, body]. */
const starts = () => vi.mocked(apiJson).mock.calls
  .filter(([, options]) => options?.method === 'POST')
  .map(([path, options]) => [path, options?.body]);
const listCalls = () => vi.mocked(apiJson).mock.calls.filter(([path]) => String(path).startsWith('/api/agent-runs')).length;
const sleep = (/** @type {number} */ ms) => new Promise((resolve) => setTimeout(resolve, ms));

describe('the LLM action buttons', () => {
  it('shows the reason a start was refused and offers a retry, then hides once it starts', async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    const runs = { list: /** @type {unknown[]} */ ([]), start: /** @type {unknown} */ (httpError(403, 'Summarizer writes its results as you. Missing permission: transforms:Create')) };
    serveAgents(runs);
    const user = userEvent.setup();
    renderFile();

    await user.click(await screen.findByRole('button', { name: SUMMARIZE }));
    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /Missing permission: transforms:Create/);

    runs.start = { run_id: 'run-1', status: 'queued', done: false };
    runs.list = [agentRun()];
    await user.click(screen.getByRole('button', { name: `Retry: ${SUMMARIZE}` }));
    await screen.findByText(/Summarization started/);
    assert.equal(screen.queryByRole('button', { name: new RegExp(SUMMARIZE.replace(/[()]/g, '\\$&')) }), null);
    assert.equal(screen.queryByRole('alert'), null);
    // Each run starts with the file's ID, and links to its page
    assert.deepEqual(starts(), [
      ['/api/agents/text-summarizer/runs', { input: { object_id: OBJECT_ID } }],
      ['/api/agents/text-summarizer/runs', { input: { object_id: OBJECT_ID } }],
    ]);
    assert.equal(screen.getByRole('link', { name: 'View run' }).getAttribute('href'), '/agent-runs/run-1');
  });

  it('starts the translation with its language, as the translator', async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    serveAgents({ list: [] });
    const user = userEvent.setup();
    renderFile();

    await user.click(await screen.findByRole('button', { name: 'Translate Document (via LLM)' }));
    await user.click(await screen.findByRole('button', { name: 'Translate' }));
    await screen.findByText(/Translation started/);
    assert.deepEqual(starts(), [['/api/agents/translator/runs', { input: { object_id: OBJECT_ID, target_language: 'English' } }]]);
  });

  it('offers no action without agents:Run, and reads no runs', async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    serveAgents({ list: [] });
    permissions.delete('agents:Run');
    renderFile();

    await screen.findAllByTestId('editor');
    assert.equal(screen.queryByRole('button', { name: SUMMARIZE }), null);
    assert.equal(listCalls(), 0);
  });
});

describe('a job followed through the file\'s runs', () => {
  it('polls while the run is queued or running, and stops once it ends', async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    const runs = { list: /** @type {unknown[]} */ ([]) };
    serveAgents(runs);
    const user = userEvent.setup();
    renderFile();

    runs.list = [agentRun({ status: 'queued' })];
    await user.click(await screen.findByRole('button', { name: SUMMARIZE }));
    await screen.findByText(/Summarization started/);
    // Still running: asked again
    runs.list = [agentRun({ status: 'running' })];
    const before = listCalls();
    await waitFor(() => assert.ok(listCalls() > before + 1));
    screen.getByText(/Summarization started/);

    // Ended: the transform (not this test's stub) would hide the button; the page stops asking
    runs.list = [agentRun({ status: 'succeeded' })];
    await waitFor(() => screen.getByRole('button', { name: SUMMARIZE }));
    await sleep(60);
    const after = listCalls();
    await sleep(120);
    assert.equal(listCalls(), after);
  });

  it('shows a failed run with its error kind and message, linked, and keeps it hidden once dismissed', async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    serveAgents({ list: [agentRun({ status: 'failed', error_kind: 'model', error: 'the output did not match the schema' })] });
    const user = userEvent.setup();
    const view = renderFile();

    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /The summarization failed: model error: the output did not match the schema/);
    assert.equal(within(alert).getByRole('link', { name: 'View run' }).getAttribute('href'), '/agent-runs/run-1');
    screen.getByRole('button', { name: `Retry: ${SUMMARIZE}` });

    await user.click(within(alert).getByRole('button', { name: 'Dismiss' }));
    assert.equal(screen.queryByRole('alert'), null);
    screen.getByRole('button', { name: SUMMARIZE });
    // Still hidden when the page is opened again this session
    view.unmount();
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    renderFile();
    await screen.findByRole('button', { name: SUMMARIZE });
    assert.equal(screen.queryByRole('alert'), null);
  });

  it('stops polling when the page is left', async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    serveAgents({ list: [agentRun({ status: 'running' })] });
    const view = renderFile();

    await screen.findByText(/Summarization started/);
    view.unmount();
    await sleep(40);
    const after = listCalls();
    await sleep(120);
    assert.equal(listCalls(), after);
  });
});

describe('transform tabs', () => {
  it('shows a CSV transform without a declared display type as a table', async () => {
    const csvId = '22222222-2222-2222-2222-222222222222';
    const csv = { type: 'csv', transform_object_id: csvId, metadata: { file_name: 'rows.csv', display_title: 'Rows' } };
    serve(fileRecord({ transforms: [csv] }), new TextEncoder().encode('hello world'), {
      [csvId]: new TextEncoder().encode('user,host\nalice,ws01\n'),
    });
    const user = userEvent.setup();
    renderFile();

    await user.click(await screen.findByRole('tab', { name: /Rows/ }));
    await screen.findByText('alice');
    screen.getByText('ws01');
  });

  it('renders a markdown transform without loading its external images', async () => {
    const noteId = '33333333-3333-3333-3333-333333333333';
    const note = {
      type: 'mcp_note', transform_object_id: noteId,
      metadata: { file_name: 'note.md', display_title: 'Note', display_type_in_dashboard: 'markdown' },
    };
    serve(fileRecord({ transforms: [note] }), new TextEncoder().encode('hello world'), {
      [noteId]: new TextEncoder().encode('# Note\n\n![x](https://example.invalid/a.png)\n\n<script>alert(1)</script>'),
    });
    const user = userEvent.setup();
    const { container } = renderFile();

    await user.click(await screen.findByRole('tab', { name: /Note/ }));
    await screen.findByText('https://example.invalid/a.png');
    assert.equal(container.querySelectorAll('img[src*="example.invalid"], script').length, 0);
    screen.getByText('<script>alert(1)</script>');
  });
});

describe("a failed decompilation's log", () => {
  it('opens as a text tab of its own', async () => {
    const logId = '66666666-6666-6666-6666-666666666666';
    const log = {
      type: 'decompilation',
      transform_object_id: logId,
      metadata: {
        decompiler: 'kuna', status: 'failed', file_name: 'tool.exe.kuna.log', display_title: 'Decompilation failed (kuna)',
        offer_as_download: true, display_type_in_dashboard: 'monaco', error: 'kuna exited with status 137',
      },
    };
    serve(fileRecord({ transforms: [log] }), new TextEncoder().encode('hello world'), {
      [logId]: new TextEncoder().encode('Decompilation with kuna failed: kuna exited with status 137\n\nout of memory'),
    });
    const user = userEvent.setup();
    renderFile();

    await user.click(await screen.findByRole('tab', { name: /Decompilation failed \(kuna\)/ }));
    await waitFor(() => {
      const texts = screen.getAllByTestId('editor').map((editor) => editor.textContent ?? '');
      assert.ok(texts.some((text) => text.includes('out of memory')), JSON.stringify(texts));
    });
  });
});

describe('text decoding', () => {
  it('opens a file with a UTF-32 byte-order mark instead of failing the page', async () => {
    // UTF-32 BE mark, then "hi": browsers can't decode UTF-32 (new TextDecoder('utf-32be') throws)
    const bytes = new Uint8Array([0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x68, 0x00, 0x00, 0x00, 0x69]);
    serve(fileRecord({ size: bytes.length }), bytes);
    renderFile();

    // Decoded as UTF-8: FE FF aren't valid UTF-8, so each becomes U+FFFD
    await waitFor(() => {
      const texts = screen.getAllByTestId('editor').map((editor) => editor.textContent);
      assert.ok(texts.includes('\0\0\uFFFD\uFFFD\0\0\0h\0\0\0i'), JSON.stringify(texts));
    });
    assert.equal(screen.queryByText(/error/i), null);
  });
});
