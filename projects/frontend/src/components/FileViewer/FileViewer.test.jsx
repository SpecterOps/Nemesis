// @vitest-environment jsdom
// The file page against a stubbed API: the LLM action buttons, transform tabs and text decoding.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch, apiJson } from '@/utils/api';
import { cachedFetch } from '@/utils/fileCache';
import { getHasuraWsClient } from '@/utils/hasura';
import FileViewer from './FileViewer';

vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiFetch: vi.fn(),
  apiJson: vi.fn(),
}));
vi.mock('@/utils/fileCache', () => ({ cachedFetch: vi.fn() }));
vi.mock('@/utils/hasura', () => ({ getHasuraWsClient: vi.fn(() => ({ subscribe: () => () => {} })) }));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [{ llm: true }] }));
// What the user holds in the active project (a Lead's file permissions by default; each test may narrow it)
const LEAD = [
  'files:List', 'files:View', 'files:Download', 'files:Upload', 'files:MarkViewed', 'files:Tag', 'files:RunEnrichment',
  'files:Link', 'findings:List', 'findings:View', 'assistants:Chat', 'assistants:RunAnalysis',
];
const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]), missing: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    username: 'analyst',
    can: (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n)),
    projectId: 'id-alpha', activeProject: { id: 'id-alpha', name: 'alpha', assistants_missing: me.missing },
  }),
}));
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
  me.held = LEAD;
  me.missing = [];
  vi.mocked(apiFetch).mockClear();
  vi.mocked(cachedFetch).mockClear();
  sessionStorage.clear();
  vi.mocked(apiJson).mockReset();
  // The page logs the failures these tests cause on purpose
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('the LLM action buttons', () => {
  it('offers a retry when the job fails to start, then hides once it starts', async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    vi.mocked(apiJson)
      .mockRejectedValueOnce(Object.assign(new Error('Agent service unavailable'), { status: 503 }))
      .mockResolvedValueOnce({ success: true });
    const user = userEvent.setup();
    renderFile();

    await user.click(await screen.findByRole('button', { name: SUMMARIZE }));
    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /Agent service unavailable/);

    await user.click(screen.getByRole('button', { name: `Retry: ${SUMMARIZE}` }));
    await screen.findByText(/Summarization started/);
    assert.equal(screen.queryByRole('button', { name: new RegExp(SUMMARIZE.replace(/[()]/g, '\\$&')) }), null);
    assert.equal(screen.queryByRole('alert'), null);
    assert.deepEqual(vi.mocked(apiJson).mock.calls.map(([path]) => path), [
      '/api/agents/text_summarizer',
      '/api/agents/text_summarizer',
    ]);
  });

  it("treats the agents service's success: false as a failure", async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    vi.mocked(apiJson).mockResolvedValueOnce({ success: false, error: 'file has no text' });
    const user = userEvent.setup();
    renderFile();

    await user.click(await screen.findByRole('button', { name: SUMMARIZE }));
    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /The AI service could not start the summarization\./);
    // The agents service's reason is the details, folded away, and in the console
    assert.equal(within(alert).getByText('file has no text').hidden, true);
    assert.ok(vi.mocked(console.error).mock.calls.some((call) => call.includes('file has no text')));
    screen.getByRole('button', { name: `Retry: ${SUMMARIZE}` });
  });
});

describe('a job that fails after it started', () => {
  it("shows the agents service's record of the failure, live, with a retry", async () => {
    // The agents service records a failure as an agent_run transform; the page's subscription brings it in
    /** @type {((payload: { data: unknown }) => void) | undefined} */
    let push;
    vi.mocked(getHasuraWsClient).mockReturnValue(/** @type {any} */ ({
      subscribe: (/** @type {unknown} */ _query, /** @type {{ next: (p: { data: unknown }) => void }} */ sink) => {
        push = sink.next;
        return () => {};
      },
    }));
    const file = fileRecord();
    serve(file, new TextEncoder().encode('hello world'));
    vi.mocked(apiJson).mockResolvedValueOnce({ success: true, run_id: 'run-1' });
    const user = userEvent.setup();
    const view = renderFile();

    await user.click(await screen.findByRole('button', { name: SUMMARIZE }));
    await screen.findByText(/Summarization started/);
    const failed = {
      type: 'agent_run',
      transform_object_id: '44444444-4444-4444-4444-444444444444',
      metadata: {
        agent: 'text_summarizer', run_id: 'run-1', status: 'failed', updated_at: new Date().toISOString(),
        message: "The summarization failed: the LLM provider refused the request's credentials.",
        details: 'ModelHTTPError: status_code: 401',
      },
    };
    push?.({ data: { files_enriched: [{ object_id: OBJECT_ID, updated_at: 'later', transforms: [failed] }] } });

    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /refused the request's credentials/);
    within(alert).getByText('ModelHTTPError: status_code: 401');
    screen.getByRole('button', { name: `Retry: ${SUMMARIZE}` });

    // Dismissed, the failure goes and the action is offered as new; it stays hidden on a reload this session
    await user.click(within(alert).getByRole('button', { name: 'Dismiss' }));
    assert.equal(screen.queryByRole('alert'), null);
    screen.getByRole('button', { name: SUMMARIZE });
    view.unmount();
    serve(fileRecord({ transforms: [failed] }), new TextEncoder().encode('hello world'));
    renderFile();
    await screen.findByRole('button', { name: SUMMARIZE });
    assert.equal(screen.queryByRole('alert'), null);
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

describe('what the user may do with the file', () => {
  it('shows every action to a Lead, with no warning about the agents', async () => {
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    renderFile();
    await screen.findByRole('button', { name: SUMMARIZE });
    screen.getByRole('button', { name: 'Download' });
    screen.getByRole('button', { name: /Findings: 0/ });
    screen.getByRole('button', { name: /View Raw/ });
    assert.equal(screen.queryByRole('note', { name: 'Limited results' }), null);
  });

  it('hides the download, the findings and the AI agents from someone who only reads the files', async () => {
    me.held = ['files:List', 'files:View', 'files:Download'];
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    renderFile();
    await screen.findByRole('button', { name: 'Download' });
    assert.equal(screen.queryByRole('button', { name: /Findings:/ }), null);
    assert.equal(screen.queryByRole('button', { name: SUMMARIZE }), null);
    assert.equal(screen.queryByRole('button', { name: /Translate/ }), null);
  });

  it('shows the content with files:View alone, fetched for viewing, with no way to save it', async () => {
    me.held = ['files:List', 'files:View'];
    serve(fileRecord({ transforms: [{ type: 'pdf', transform_object_id: '55555555-5555-5555-5555-555555555555', metadata: { file_name: 'notes.pdf', display_title: 'PDF', offer_as_download: true } }] }), new TextEncoder().encode('hello world'));
    renderFile();
    await waitFor(() => assert.ok(screen.getAllByTestId('editor').some((e) => e.textContent === 'hello world')));
    screen.getByRole('button', { name: /View Raw/ });
    assert.equal(screen.queryByRole('button', { name: 'Download' }), null);
    assert.equal(screen.queryByRole('button', { name: /Download PDF/ }), null);
    assert.equal(screen.queryByText(/doesn't include file content/), null);
    // Viewing never asks the server to save: no download or name parameter
    const urls = vi.mocked(cachedFetch).mock.calls.map(([url]) => String(url));
    assert.ok(urls.length > 0);
    assert.ok(urls.every((url) => !/[?&](download|name)=/.test(url)), JSON.stringify(urls));
  });

  it('saves the file with files:Download, asking the server for a download', async () => {
    me.held = ['files:List', 'files:View', 'files:Download'];
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    const user = userEvent.setup();
    renderFile();
    await user.click(await screen.findByRole('button', { name: 'Download' }));
    await waitFor(() => assert.ok(
      vi.mocked(apiFetch).mock.calls.some(([url]) => url === `/api/files/${OBJECT_ID}?download=true`),
      JSON.stringify(vi.mocked(apiFetch).mock.calls.map(([url]) => url)),
    ));
  });

  it('shows no content, and fetches none, without files:View', async () => {
    me.held = ['files:List'];
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    renderFile();
    await screen.findByText(/doesn't include file content/);
    assert.equal(screen.queryByRole('button', { name: /View Raw/ }), null);
    assert.equal(vi.mocked(cachedFetch).mock.calls.length, 0);
  });

  it('records the view only with files:MarkViewed', async () => {
    me.held = ['files:List', 'files:View', 'files:Download'];
    serve(fileRecord({ object_id: '77777777-7777-7777-7777-777777777777' }), new TextEncoder().encode('hello world'));
    render(
      <MemoryRouter initialEntries={['/files/77777777-7777-7777-7777-777777777777']}>
        <Routes>
          <Route path="/files/:objectId" element={<FileViewer />} />
        </Routes>
      </MemoryRouter>,
    );
    await screen.findByRole('button', { name: 'Download' });
    const bodies = vi.mocked(apiFetch).mock.calls.map(([, init]) => (typeof init?.body === 'string' ? init.body : ''));
    assert.equal(bodies.some((body) => body.includes('InsertFileView')), false);
  });

  it('warns before an agent run what the agents will leave out', async () => {
    me.missing = ['credentials:ViewChromium'];
    serve(fileRecord(), new TextEncoder().encode('hello world'));
    renderFile();
    await screen.findByRole('button', { name: SUMMARIZE });
    const note = screen.getByRole('note', { name: 'Limited results' });
    assert.match(note.textContent ?? '', /The AI agents can read only what you can/);
    assert.match(note.textContent ?? '', /view browser data \(credentials:ViewChromium\)/);
  });
});
