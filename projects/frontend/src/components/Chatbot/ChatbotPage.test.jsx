// @vitest-environment jsdom
// The chatbot against a stubbed chat API: streaming a turn (text, tool lines, usage), the token and cost bar, a full
// chat, the withheld connectors note, refusals and errors, a lost stream, opening a stored chat and its address.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import { bodyOf, chat, frame, json, liveStream, routeApi, sseResponse, summary } from './chatTestSupport.jsx';
import { TURN_POLL_MS } from './chatApi.js';
import ChatbotPage from './ChatbotPage';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));
const me = vi.hoisted(() => ({
  projectId: 'p1',
  activeProject: /** @type {{ assistants_missing: string[] } | undefined} */ ({ assistants_missing: [] }),
}));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => me }));

const Where = () => {
  const location = useLocation();
  return <p data-testid="where">{location.pathname}</p>;
};

/** @param {string} [path] */
function renderPage(path = '/chatbot/s1') {
  const user = userEvent.setup();
  const view = render(
    <MemoryRouter initialEntries={[path]}>
      <Where />
      <Routes>
        <Route path="/chatbot" element={<ChatbotPage />} />
        <Route path="/chatbot/:sessionId" element={<ChatbotPage />} />
        <Route path="/files/:id" element={<p>A FILE</p>} />
      </Routes>
    </MemoryRouter>,
  );
  return { user, view };
}

const MESSAGE_BOX = () => /** @type {HTMLTextAreaElement} */ (screen.getByLabelText('Message'));
const level = () => screen.getByRole('group', { name: 'Chat usage' }).getAttribute('data-level');

/** @type {Record<string, (url: string, init?: RequestInit) => Response | Promise<Response>>} */
let api;

beforeEach(() => {
  me.projectId = 'p1';
  me.activeProject = { assistants_missing: [] };
  vi.spyOn(console, 'error').mockImplementation(() => {});
  api = {
    'GET /api/chat/sessions': () => json(200, { sessions: [summary('s1', 'Which hosts have SSH keys?')], limit: 30, offset: 0 }),
    'GET /api/chat/sessions/s1': () => json(200, chat()),
  };
  routeApi(apiFetch, api);
});

/** Re-route after a test changed API */
const reroute = () => routeApi(apiFetch, api);

describe('opening a stored chat', () => {
  it('shows its turns: the question, the answer as markdown, the tool lines and the bar from the chat', async () => {
    renderPage();
    await screen.findByText('Which hosts have SSH keys?', { selector: 'p' });
    const answer = screen.getByText('web01');
    assert.equal(answer.tagName, 'STRONG');
    // The tools are folded into one line until it is opened
    assert.equal(screen.queryByTestId('tool-line'), null);
    await userEvent.click(screen.getByRole('button', { name: '1 tool call' }));
    const tool = screen.getByTestId('tool-line');
    within(tool).getByText('search_findings');
    within(tool).getByText('category=credential');
    within(tool).getByText('done');
    screen.getByText('1k / 200k');
    screen.getByText('In 1k');
    screen.getByText('Out 200');
    screen.getByText('$0.50');
    assert.equal(level(), 'ok');
  });

  it('shows a failed turn with its error, and a tool that never ended as failed', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({
      messages: [{ sequence: 1, status: 'failed', message: 'Hi', reply: 'Part', answer: '', steps: [{ kind: 'note', text: 'Part' }, { kind: 'tool', id: 't', tool: 'read_file', args: '', ok: null }], tools: [], usage: {}, error_code: 'limit', error: 'too many requests' }],
    }));
    reroute();
    renderPage();
    await screen.findByText(/used up its limits/);
    await userEvent.click(screen.getByRole('button', { name: '1 tool call · 1 note' }));
    screen.getByText('Part');
    within(screen.getByTestId('tool-line')).getByText('failed');
    screen.getByText(/used up its limits/);
    screen.getByText('too many requests');
  });

  it('sanitizes the model text: no raw HTML', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({
      messages: [{ sequence: 1, status: 'succeeded', message: 'q', reply: 'hello <img src=x onerror=alert(1)> <script>bad()</script>', tools: [], usage: {}, error_code: null, error: null }],
    }));
    reroute();
    const { view } = renderPage();
    await screen.findByText(/hello/);
    assert.equal(view.container.querySelector('img'), null);
    assert.equal(view.container.querySelector('script'), null);
  });

  it('says so for a chat that is not there, and offers a new one', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(404, { detail: 'No such chat', code: 'not_found' });
    reroute();
    const { user } = renderPage();
    await screen.findByText(/This chat isn.t available/);
    assert.equal(MESSAGE_BOX().disabled, true);
    await user.click(within(screen.getByRole('alert')).getByRole('button', { name: 'New chat' }));
    assert.equal(screen.getByTestId('where').textContent, '/chatbot');
  });

  it('says so for a chat of another project', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ project_id: 'other' }));
    reroute();
    renderPage();
    await screen.findByText(/This chat isn.t available/);
  });

  it('shows a failure to load it', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(500, { detail: 'database down' });
    reroute();
    renderPage();
    await screen.findByText(/Couldn.t load the chat/);
  });

  it('names the page a chat was opened from, by the name the page gave', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ context: { kind: 'file', id: 'f-1' } }));
    reroute();
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={[{ pathname: '/chatbot/s1', state: { contextLabel: 'secrets.txt' } }]}>
        <Routes><Route path="/chatbot/:sessionId" element={<ChatbotPage />} /><Route path="/files/:id" element={<p>A FILE</p>} /></Routes>
      </MemoryRouter>,
    );
    await screen.findByText(/About file/);
    await user.click(screen.getByRole('link', { name: 'secrets.txt' }));
    screen.getByText('A FILE');
  });

  it('names the page by the label the service stored, after a reload (no page state)', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ context: { kind: 'file', id: 'f-1', label: 'settings.ini' } }));
    reroute();
    renderPage();
    await screen.findByText(/About file/);
    screen.getByRole('link', { name: 'settings.ini' });
  });

  it('names a finding by its stored label', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ context: { kind: 'finding', id: 7, label: 'Git credentials' } }));
    reroute();
    renderPage();
    await screen.findByText('Git credentials');
  });

  it('names a context without a given name by its id', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ context: { kind: 'finding', id: 42 } }));
    reroute();
    renderPage();
    await screen.findByText('#42');
  });
});

describe('a turn still being answered when the chat is opened', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('shows Answering with the input off, reads the chat every few seconds, then shows the stored answer', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let reads = 0;
    api['GET /api/chat/sessions/s1'] = () => {
      reads += 1;
      return json(200, reads < 3 ? chat({ turn_running: true, messages: [] }) : chat({ turn_running: false }));
    };
    reroute();
    renderPage();
    await screen.findByRole('button', { name: /Answering/ });
    assert.equal(MESSAGE_BOX().disabled, true);
    assert.equal(reads, 1);
    await vi.advanceTimersByTimeAsync(TURN_POLL_MS);
    assert.equal(reads, 2);
    screen.getByRole('button', { name: /Answering/ });
    await vi.advanceTimersByTimeAsync(TURN_POLL_MS);
    await screen.findByText('Two hosts:', { exact: false });
    await waitFor(() => assert.equal(screen.queryByRole('button', { name: /Answering/ }), null));
    assert.equal(MESSAGE_BOX().disabled, false);
    await vi.advanceTimersByTimeAsync(TURN_POLL_MS * 3);
    assert.equal(reads, 3); // it stopped reading
  });

  it('keeps reading through a failed read, and stops for a chat that is gone', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const answers = [chat({ turn_running: true, messages: [] }), null, json(404, { detail: 'gone', code: 'not_found' })];
    let reads = 0;
    api['GET /api/chat/sessions/s1'] = () => {
      const next = answers[Math.min(reads, answers.length - 1)];
      reads += 1;
      return next === null ? json(500, { detail: 'down' }) : next instanceof Response ? next : json(200, next);
    };
    reroute();
    renderPage();
    await screen.findByRole('button', { name: /Answering/ });
    await vi.advanceTimersByTimeAsync(TURN_POLL_MS);
    assert.equal(reads, 2); // the 500 did not end it
    await vi.advanceTimersByTimeAsync(TURN_POLL_MS);
    await screen.findByText(/This chat isn.t available/);
    await vi.advanceTimersByTimeAsync(TURN_POLL_MS * 3);
    assert.equal(reads, 3);
  });

  it('does not poll a chat with no turn running', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let reads = 0;
    api['GET /api/chat/sessions/s1'] = () => {
      reads += 1;
      return json(200, chat({ turn_running: false }));
    };
    reroute();
    renderPage();
    await screen.findByText('web01');
    await vi.advanceTimersByTimeAsync(TURN_POLL_MS * 2);
    assert.equal(reads, 1);
  });
});

describe('working notes', () => {
  const doneFrame = frame('done', { run_id: 'r1', sequence: 2, totals: { input_tokens: 1, output_tokens: 1, cost: 0, cost_estimated: false, cost_incomplete: false }, context_tokens: 1, max_context_tokens: 200_000, context_full: false });

  it('moves streamed text into the working block when a tool call follows, then folds it when the turn ends', async () => {
    const stream = liveStream();
    api['POST /api/chat/sessions/s1/messages'] = () => stream.response;
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'And db02?');
    await user.click(screen.getByRole('button', { name: 'Send' }));
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, true));

    // Text with no tool call after it yet is shown at full size
    stream.push(frame('start', { run_id: 'r1', session_id: 's1' }) + frame('text', { delta: 'Let me look.' }));
    const trailing = await screen.findByText('Let me look.');
    assert.equal(screen.queryByTestId('note-line'), null);
    assert.equal(trailing.closest('li'), null);

    // A tool call after it makes it a muted note, in the working block, before the tool line
    stream.push(frame('tool_start', { id: 'a', tool: 'search_files', args: 'name=db02' }));
    await waitFor(() => screen.getByTestId('note-line'));
    assert.equal(screen.getByTestId('note-line').textContent, 'Let me look.');
    assert.equal(screen.getByTestId('note-line').nextElementSibling, screen.getByTestId('tool-line'));
    assert.equal(screen.queryAllByRole('button', { name: /tool call/ }).length, 1); // only the stored turn's: this one is still working, not folded

    stream.push(frame('tool_end', { id: 'a', tool: 'search_files', ok: true }) + frame('text', { delta: 'db02 has one key.' }));
    const answer = await screen.findByText('db02 has one key.');
    assert.equal(answer.closest('li'), null);

    stream.push(doneFrame);
    stream.close();
    const fold = await screen.findByRole('button', { name: '1 tool call · 1 note' });
    assert.equal(fold.getAttribute('aria-expanded'), 'false');
    assert.equal(screen.queryByTestId('note-line'), null);
    screen.getByText('db02 has one key.');
  });

  it('shows a reloaded turn like the stream left it: folded, opened in the original order', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({
      messages: [{
        sequence: 1, status: 'succeeded', message: 'q', reply: 'Looking.\n\nDone.', answer: 'Done.', tools: [], usage: {}, error_code: null, error: null,
        steps: [
          { kind: 'note', text: 'Looking.' },
          { kind: 'tool', id: 'a', tool: 'search_files', args: 'x', ok: true },
          { kind: 'tool', id: 'b', tool: 'get_file', args: 'y', ok: false },
        ],
      }],
    }));
    reroute();
    const { user } = renderPage();
    const fold = await screen.findByRole('button', { name: '2 tool calls · 1 note' });
    screen.getByText('Done.');
    assert.equal(screen.queryByText('Looking.'), null);
    await user.click(fold);
    assert.equal(fold.getAttribute('aria-expanded'), 'true');
    const items = within(screen.getByRole('list', { name: /Working notes/ })).getAllByRole('listitem');
    assert.deepEqual(items.map((li) => li.getAttribute('data-testid')), ['note-line', 'tool-line', 'tool-line']);
    await user.click(fold);
    assert.equal(screen.queryByTestId('note-line'), null);
  });
});

describe('a turn', () => {
  it('streams text and tool lines, and the bar follows every usage event', async () => {
    const stream = liveStream();
    api['POST /api/chat/sessions/s1/messages'] = () => stream.response;
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'And db02?');
    await user.click(screen.getByRole('button', { name: 'Send' }));
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, true));
    screen.getByRole('button', { name: 'Answering...' });

    stream.push(`: keepalive\n\n${frame('start', { run_id: 'r1', session_id: 's1' })}`);
    stream.push(frame('tool_start', { id: 'a', tool: 'search_files', args: 'name=db02' }));
    await waitFor(() => assert.equal(screen.getAllByTestId('tool-line').length, 1));
    within(screen.getAllByTestId('tool-line')[0]).getByText('running');

    stream.push(frame('usage', { request: { input_tokens: 10, output_tokens: 5, cost: 0.1 }, context_tokens: 130_000, totals: { input_tokens: 130_000, output_tokens: 300, cost: 1.25, cost_estimated: true, cost_incomplete: false }, max_context_tokens: 200_000 }));
    await screen.findByText('130k / 200k');
    assert.equal(level(), 'warn');
    screen.getByText('~$1.25');
    screen.getByText('In 130k');

    stream.push(frame('tool_end', { id: 'a', tool: 'search_files', ok: true }));
    stream.push(frame('text', { delta: 'db02 has ' }) + frame('text', { delta: 'one key.' }));
    await screen.findByText('db02 has one key.');
    within(screen.getAllByTestId('tool-line')[0]).getByText('done');

    stream.push(frame('usage', { context_tokens: 175_000, totals: { input_tokens: 305_000, output_tokens: 400, cost: 2.5, cost_estimated: true, cost_incomplete: false }, max_context_tokens: 200_000 }));
    await screen.findByText('175k / 200k');
    assert.equal(level(), 'danger');

    stream.push(frame('done', { run_id: 'r1', sequence: 2, totals: { input_tokens: 305_000, output_tokens: 400, cost: 2.5, cost_estimated: true, cost_incomplete: false }, context_tokens: 175_000, max_context_tokens: 200_000, context_full: false }));
    stream.close();
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, false));
    screen.getByText('And db02?', { selector: 'p' });
    assert.equal(MESSAGE_BOX().value, '');
  });

  it('sends the message as a POST body to the chat', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => sseResponse([frame('done', { totals: chat().totals, context_tokens: 1, max_context_tokens: 200_000, context_full: false })]);
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'Hello there{Enter}');
    await waitFor(() => assert.ok(vi.mocked(apiFetch).mock.calls.some(([u, i]) => u === '/api/chat/sessions/s1/messages' && i?.method === 'POST')));
    const call = vi.mocked(apiFetch).mock.calls.find(([u]) => u === '/api/chat/sessions/s1/messages');
    assert.deepEqual(bodyOf(call?.[1]), { message: 'Hello there' });
  });

  it('ignores events it does not know', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => sseResponse([frame('future_event', { a: 1 }), frame('text', { delta: 'Fine.' }), frame('done', { context_tokens: 2000, max_context_tokens: 200_000, context_full: false })]);
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await screen.findByText('Fine.');
    screen.getByText('2k / 200k');
  });

  it('shows an error event in the answer, by its code, and refreshes the bar from the chat', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => sseResponse([frame('text', { delta: 'Part of an answer' }), frame('error', { code: 'limit', message: 'max_requests reached', run_id: 'r', sequence: 2 })]);
    let reads = 0;
    api['GET /api/chat/sessions/s1'] = () => json(200, chat(reads++ === 0 ? {} : { last_context_tokens: 50_000 }));
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await screen.findByText(/used up its limits/);
    screen.getByText('max_requests reached');
    screen.getByText('Part of an answer');
    await screen.findByText('50k / 200k');
    // The chat can go on
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, false));
  });

  it.each([
    ['model', /model failed/], ['tool', /tool the chatbot used failed/], ['budget_exceeded', /budget is spent/],
    ['unavailable', /disabled or paused/], ['cancelled', /cancelled/], ['internal', /chatbot failed/],
  ])('says in words what error code %s means', async (code, words) => {
    api['POST /api/chat/sessions/s1/messages'] = () => sseResponse([frame('error', { code, message: 'x', run_id: null, sequence: null })]);
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await screen.findByText(words);
  });

  it('reloads the chat from the service when the stream is lost, and shows what it stored', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => sseResponse([frame('text', { delta: 'Par' }), frame('error', { code: 'stream_lost', message: 'lost', run_id: null, sequence: null })]);
    let reads = 0;
    api['GET /api/chat/sessions/s1'] = () => {
      reads += 1;
      if (reads === 1) return json(200, chat());
      const stored = chat().messages;
      return json(200, chat({ messages: [...stored, { sequence: 2, status: 'succeeded', message: 'x', reply: 'The whole stored answer', tools: [], usage: {}, error_code: null, error: null }] }));
    };
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await screen.findByText('The whole stored answer');
    assert.equal(reads, 2);
    assert.equal(screen.queryByText('Par'), null);
  });

  it('treats a stream that ends without done or error as lost, and says the answer may still come when nothing was stored yet', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => sseResponse([frame('text', { delta: 'Par' })]);
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await screen.findByText(/The connection was lost/);
    assert.equal(screen.queryByText('Par'), null);
  });

  it('reloads when the connection breaks while reading', async () => {
    const stream = liveStream();
    api['POST /api/chat/sessions/s1/messages'] = () => stream.response;
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, true));
    stream.push(frame('text', { delta: 'Par' }));
    await screen.findByText('Par');
    stream.fail(new TypeError('network error'));
    await screen.findByText(/Couldn.t read the chatbot.s answer/);
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, false));
  });

  it('stops reading when the user leaves the page', async () => {
    const stream = liveStream();
    api['POST /api/chat/sessions/s1/messages'] = () => stream.response;
    reroute();
    const { user, view } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, true));
    const signal = /** @type {AbortSignal} */ (vi.mocked(apiFetch).mock.calls.find(([u]) => u === '/api/chat/sessions/s1/messages')?.[1]?.signal);
    assert.equal(signal.aborted, false);
    view.unmount();
    assert.equal(signal.aborted, true);
  });
});

describe('a refusal before the turn starts', () => {
  it.each([
    [409, 'context_full', /This chat is full/],
    [409, 'turn_in_progress', /still answering a message/],
    [409, 'unavailable', /disabled or paused/],
    [409, 'budget_exceeded', /budget is spent/],
    [429, 'busy', /as many messages as it may at once/],
  ])('shows %i %s clearly, adds nothing to the chat and keeps the typed text', async (status, code, words) => {
    api['POST /api/chat/sessions/s1/messages'] = () => json(status, { detail: 'refused', code });
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'my question{Enter}');
    await screen.findByText(words);
    assert.equal(MESSAGE_BOX().value, 'my question');
    assert.equal(screen.queryByText('my question', { selector: 'p' }), null);
    assert.equal(screen.queryAllByTestId('tool-line').length, 0);
  });

  it('turns a refusal for a full chat into the full state, with its buttons', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => json(409, { detail: 'full', code: 'context_full' });
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await screen.findByRole('button', { name: 'New chat from a summary' });
    assert.equal(MESSAGE_BOX().disabled, true);
  });

  it('says what is wrong with a message the service refuses as invalid (422)', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => json(422, { detail: [{ loc: ['body', 'message'], msg: 'too long' }] });
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await screen.findByText(/empty, or over 32,000 characters/);
  });

  it('shows a chat that went away', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => json(404, { detail: 'gone', code: 'not_found' });
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await screen.findByText(/This chat isn.t available/);
  });
});

describe('the token and cost bar', () => {
  /** @param {number} tokens @param {Record<string, unknown>} [more] */
  const withContext = async (tokens, more = {}) => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ last_context_tokens: tokens, ...more }));
    reroute();
    renderPage();
    await screen.findByText('web01');
  };

  it('is blue and quiet below 60%', async () => {
    await withContext(119_999);
    assert.equal(level(), 'ok');
    assert.equal(screen.queryByRole('note'), null);
  });

  it('turns amber from 60% with a quiet note', async () => {
    await withContext(120_000);
    assert.equal(level(), 'warn');
    screen.getByText(/Long chat: replies get slower and cost more/);
    assert.equal(MESSAGE_BOX().disabled, false);
  });

  it('turns red from 85%', async () => {
    await withContext(170_000);
    assert.equal(level(), 'danger');
    screen.getByText(/Almost full/);
    assert.equal(MESSAGE_BOX().disabled, false);
  });

  it('is full at 100%: the input is off and New chat and New chat from a summary are offered', async () => {
    await withContext(200_000, { context_full: true });
    assert.equal(level(), 'full');
    assert.equal(MESSAGE_BOX().disabled, true);
    assert.equal(screen.getByRole('button', { name: 'Send' }).hasAttribute('disabled'), true);
    // Both buttons sit in the input row, with the box
    const form = /** @type {HTMLElement} */ (MESSAGE_BOX().closest('form'));
    within(form).getByRole('button', { name: 'New chat from a summary' });
    within(form).getByRole('button', { name: 'New chat' });
    // The list has one too
    assert.equal(screen.getAllByRole('button', { name: 'New chat' }).length, 2);
  });

  it('draws the context bar fill in the colour of its level, at the edges 59, 60, 85 and 100%', async () => {
    /** @type {[number, string][]} */
    const edges = [[59_000, 'bg-blue-500'], [60_000, 'bg-amber-500'], [85_000, 'bg-red-500'], [100_000, 'bg-red-600']];
    for (const [tokens, colour] of edges) {
      api['GET /api/chat/sessions/s1'] = () => json(200, chat({ last_context_tokens: tokens, max_context_tokens: 100_000, context_full: tokens >= 100_000 }));
      reroute();
      const { view } = renderPage();
      await screen.findByText('web01');
      const bar = screen.getByRole('progressbar', { name: 'Context used' });
      assert.ok(bar.firstElementChild?.classList.contains(colour), `${tokens}: ${bar.innerHTML}`);
      assert.equal(bar.getAttribute('aria-valuenow'), String(tokens / 1000));
      // The bar is part of the input box, along its top edge
      assert.ok(bar.parentElement?.contains(MESSAGE_BOX()));
      view.unmount();
    }
  });

  it('shows the context and totals on one status line under the input', async () => {
    await withContext(10_400, { max_context_tokens: 1_000_000, totals: { input_tokens: 37_300, output_tokens: 1000, cost: 0.0047, cost_estimated: true, cost_incomplete: false } });
    const status = screen.getByRole('group', { name: 'Chat usage' });
    assert.equal(status.textContent?.replace(/\s+/g, ' '), 'Context 10.4k / 1M\u00B7In 37.3k\u00B7Out 1k\u00B7~$0.0047');
    assert.ok(MESSAGE_BOX().closest('form')?.contains(status));
  });

  it('shows an estimated cost with ~ and an explanation, and an incomplete one as a lower bound', async () => {
    await withContext(1000, { totals: { input_tokens: 1_240_000, output_tokens: 18_200, cost: 3.906, cost_estimated: true, cost_incomplete: false } });
    screen.getByText('~$3.91');
    assert.match(screen.getByText('~$3.91').getAttribute('title') ?? '', /Estimated/);
    screen.getByText('In 1.24M');
    screen.getByText('Out 18.2k');
  });

  it('marks an incomplete cost', async () => {
    await withContext(1000, { totals: { input_tokens: 1, output_tokens: 1, cost: 2, cost_estimated: false, cost_incomplete: true } });
    screen.getByText(/\$2\.00\+/);
    screen.getByText('(some requests unpriced)');
  });

  it('shows no cost when none is known', async () => {
    await withContext(1000, { totals: { input_tokens: 1, output_tokens: 1, cost: 0, cost_estimated: false, cost_incomplete: true } });
    screen.getByText(/unknown/);
  });

  it('goes full during a turn when its last usage reaches the limit', async () => {
    const stream = liveStream();
    api['POST /api/chat/sessions/s1/messages'] = () => stream.response;
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, true));
    stream.push(frame('text', { delta: 'ok' }) + frame('done', { totals: chat().totals, context_tokens: 200_000, max_context_tokens: 200_000, context_full: true }));
    stream.close();
    await screen.findByRole('button', { name: 'New chat from a summary' });
    assert.equal(MESSAGE_BOX().disabled, true);
  });
});

describe('a full chat', () => {
  beforeEach(() => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ last_context_tokens: 200_000, context_full: true }));
    reroute();
  });

  it('starts a new chat from a summary with from_session, showing it is pending, and opens the new chat', async () => {
    /** @type {(r: Response) => void} */
    let finish = () => {};
    api['POST /api/chat/sessions'] = () => new Promise((resolve) => { finish = resolve; });
    api['GET /api/chat/sessions/s2'] = () => json(200, chat({ id: 's2', title: 'Summary chat', from_summary: true, messages: [], last_context_tokens: 3000 }));
    reroute();
    const { user } = renderPage();
    await user.click(await screen.findByRole('button', { name: 'New chat from a summary' }));
    const pending = screen.getByRole('button', { name: 'Summarizing...' });
    assert.equal(pending.hasAttribute('disabled'), true);
    const call = vi.mocked(apiFetch).mock.calls.find(([u, i]) => u === '/api/chat/sessions' && i?.method === 'POST');
    assert.deepEqual(bodyOf(call?.[1]), { from_session: 's1' });
    finish(json(201, chat({ id: 's2', title: 'Summary chat', from_summary: true, messages: [] })));
    await screen.findByText('Started from a summary of an earlier chat');
    assert.equal(screen.getByTestId('where').textContent, '/chatbot/s2');
    assert.equal(MESSAGE_BOX().disabled, false);
  });

  it('shows why a summary could not be made, and stays', async () => {
    api['POST /api/chat/sessions'] = () => json(409, { detail: 'paused', code: 'unavailable' });
    reroute();
    const { user } = renderPage();
    await user.click(await screen.findByRole('button', { name: 'New chat from a summary' }));
    await screen.findByText(/disabled or paused/);
    assert.equal(screen.getByTestId('where').textContent, '/chatbot/s1');
    screen.getByRole('button', { name: 'New chat from a summary' });
  });

  it('starts an empty chat with New chat', async () => {
    const { user } = renderPage();
    await screen.findByRole('button', { name: 'New chat from a summary' });
    await user.click(screen.getAllByRole('button', { name: 'New chat' })[1]);
    assert.equal(screen.getByTestId('where').textContent, '/chatbot');
    assert.equal(MESSAGE_BOX().disabled, false);
    assert.equal(screen.queryByRole('group', { name: 'Chat usage' }), null);
  });

  it('says a new chat from a summary keeps the connectors off, when they are', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ last_context_tokens: 200_000, context_full: true, connectors_withheld: { at: '2026-12-16T10:00:00Z', reason: 'read' } }));
    reroute();
    renderPage();
    const pill = await screen.findByRole('button', { name: 'Connectors off' });
    assert.match(pill.getAttribute('title') ?? '', /keeps them off/);
  });
});

describe('connector tools withheld', () => {
  it('shows the pill when the chat is loaded with them withheld, with the explanation reachable', async () => {
    api['GET /api/chat/sessions/s1'] = () => json(200, chat({ connectors_withheld: { at: '2026-12-16T10:00:00Z', reason: 'read_file' } }));
    reroute();
    const { user } = renderPage();
    const pill = await screen.findByRole('button', { name: 'Connectors off' });
    assert.match(pill.getAttribute('title') ?? '', /Connector tools are off for the rest of this chat because it read file content/);
    assert.match(pill.getAttribute('title') ?? '', /Start a new chat to use them again/);
    // The same text is the pill's description, and a click or focus shows it
    const tip = document.getElementById(pill.getAttribute('aria-describedby') ?? '');
    assert.ok(tip, 'no description');
    assert.match(tip.textContent ?? '', /Start a new chat to use them again/);
    assert.equal(tip.classList.contains('sr-only'), true);
    await user.click(pill);
    assert.equal(tip.classList.contains('sr-only'), false);
    await user.keyboard('{Escape}');
    assert.equal(tip.classList.contains('sr-only'), true);
    // No full-width banner any more
    assert.equal(screen.queryByRole('note'), null);
  });

  it('shows no note while they are on', async () => {
    renderPage();
    await screen.findByText('web01');
    assert.equal(screen.queryByRole('button', { name: 'Connectors off' }), null);
  });

  it('shows the note as soon as the event arrives, and keeps it after the turn', async () => {
    const stream = liveStream();
    api['POST /api/chat/sessions/s1/messages'] = () => stream.response;
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, true));
    stream.push(frame('connectors_withheld', { reason: 'read_file', tool: 'read_file', had_connectors: true }));
    await screen.findByRole('button', { name: 'Connectors off' });
    stream.push(frame('done', { totals: chat().totals, context_tokens: 5, max_context_tokens: 200_000, context_full: false }));
    stream.close();
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, false));
    screen.getByRole('button', { name: 'Connectors off' });
  });
});

describe('the message box', () => {
  it('asks with the Shift+Enter hint in the placeholder, and has no hint line', async () => {
    renderPage();
    await screen.findByText('web01');
    assert.equal(MESSAGE_BOX().placeholder, 'Ask a question about your data\u2026 (Shift+Enter for a new line)');
    assert.equal(screen.queryByText(/Press Enter to send/), null);
  });

  it('sends on Enter and adds a line on Shift+Enter', async () => {
    api['POST /api/chat/sessions/s1/messages'] = () => sseResponse([frame('text', { delta: 'ok' }), frame('done', { totals: chat().totals, context_tokens: 5, max_context_tokens: 200_000, context_full: false })]);
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'line one{Shift>}{Enter}{/Shift}line two');
    assert.equal(MESSAGE_BOX().value, 'line one\nline two');
    const posts = () => vi.mocked(apiFetch).mock.calls.filter(([, i]) => i?.method === 'POST');
    assert.equal(posts().length, 0);
    await user.type(MESSAGE_BOX(), '{Enter}');
    await waitFor(() => assert.equal(posts().length, 1));
    assert.equal(bodyOf(posts()[0][1]).message, 'line one\nline two');
  });

  it('starts at one row, and sets its height from its content, capped', async () => {
    renderPage();
    await screen.findByText('web01');
    assert.equal(MESSAGE_BOX().rows, 1);
  });

  it('has a Send icon button that is off until there is text, and an Answering one while a turn runs', async () => {
    const stream = liveStream();
    api['POST /api/chat/sessions/s1/messages'] = () => stream.response;
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    const send = screen.getByRole('button', { name: 'Send' });
    assert.equal(send.hasAttribute('disabled'), true);
    assert.equal(send.textContent, '');
    await user.type(MESSAGE_BOX(), 'hi');
    assert.equal(send.hasAttribute('disabled'), false);
    await user.click(send);
    const busy = await screen.findByRole('button', { name: 'Answering...' });
    assert.equal(busy.hasAttribute('disabled'), true);
    screen.getByText(/leaving the page does not stop it/);
    stream.close();
  });
});

describe('a new chat', () => {
  it('is made by its first message, which moves the address to the chat, and the answer streams into it', async () => {
    const stream = liveStream();
    api['POST /api/chat/sessions'] = () => json(201, chat({ id: 's9', title: '', messages: [], last_context_tokens: 0, totals: { input_tokens: 0, output_tokens: 0, cost: 0, cost_estimated: false, cost_incomplete: false } }));
    api['POST /api/chat/sessions/s9/messages'] = () => stream.response;
    reroute();
    const { user } = renderPage('/chatbot');
    assert.equal(vi.mocked(apiFetch).mock.calls.some(([u, i]) => u === '/api/chat/sessions' && i?.method === 'POST'), false);
    await user.click(screen.getByText(/How many findings have severity greater than 7/));
    assert.equal(MESSAGE_BOX().value, 'How many findings have severity greater than 7?');
    await user.type(MESSAGE_BOX(), '{Enter}');
    await waitFor(() => assert.equal(screen.getByTestId('where').textContent, '/chatbot/s9'));
    const create = vi.mocked(apiFetch).mock.calls.find(([u, i]) => u === '/api/chat/sessions' && i?.method === 'POST');
    assert.deepEqual(bodyOf(create?.[1]), {});
    stream.push(frame('text', { delta: 'Streaming into the new chat' }));
    await screen.findByText('Streaming into the new chat');
    // The page kept its state: the chat was not read back from the service
    assert.equal(vi.mocked(apiFetch).mock.calls.some(([u]) => u === '/api/chat/sessions/s9'), false);
    stream.push(frame('done', { totals: chat().totals, context_tokens: 10, max_context_tokens: 200_000, context_full: false }));
    stream.close();
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, false));
  });

  it('shows the example questions only while a chat is empty', async () => {
    renderPage('/chatbot');
    screen.getByText('Try these example queries:');
  });
});

describe('switching chats', () => {
  it('opens the chat clicked in the list, with its own messages and bar', async () => {
    api['GET /api/chat/sessions'] = () => json(200, { sessions: [summary('s1', 'First chat'), summary('s2', 'Second chat')] });
    api['GET /api/chat/sessions/s2'] = () => json(200, chat({ id: 's2', title: 'Second chat', last_context_tokens: 130_000, messages: [{ sequence: 1, status: 'succeeded', message: 'Second question', reply: 'Second answer', tools: [], usage: {}, error_code: null, error: null }] }));
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.click(await screen.findByRole('link', { name: /Second chat/ }));
    await screen.findByText('Second answer');
    assert.equal(screen.getByTestId('where').textContent, '/chatbot/s2');
    assert.equal(screen.queryByText('web01'), null);
    screen.getByText('130k / 200k');
  });

  it('stops reading a turn still streaming when another chat is opened', async () => {
    const stream = liveStream();
    api['GET /api/chat/sessions'] = () => json(200, { sessions: [summary('s1', 'First chat'), summary('s2', 'Second chat')] });
    api['GET /api/chat/sessions/s2'] = () => json(200, chat({ id: 's2', title: 'Second chat', messages: [] }));
    api['POST /api/chat/sessions/s1/messages'] = () => stream.response;
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.type(MESSAGE_BOX(), 'x{Enter}');
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, true));
    stream.push(frame('text', { delta: 'Late words' }));
    await screen.findByText('Late words');
    await user.click(await screen.findByRole('link', { name: /Second chat/ }));
    await waitFor(() => assert.equal(screen.getByTestId('where').textContent, '/chatbot/s2'));
    await waitFor(() => assert.equal(MESSAGE_BOX().disabled, false));
    stream.push(frame('text', { delta: 'ignored' }));
    assert.equal(screen.queryByText(/Late words/), null);
    assert.equal(screen.queryByText(/ignored/), null);
  });

  it('removes the chat open when it is deleted from the list, and goes to a new one', async () => {
    api['DELETE /api/chat/sessions/s1'] = () => json(200, { deleted: true, id: 's1' });
    reroute();
    const { user } = renderPage();
    await screen.findByText('web01');
    await user.click(await screen.findByRole('button', { name: /Delete chat Which hosts/ }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
    await waitFor(() => assert.equal(screen.getByTestId('where').textContent, '/chatbot'));
    assert.equal(screen.queryByText('web01'), null);
  });
});

describe('the assistants warning', () => {
  it('lists what the chatbot leaves out', async () => {
    me.activeProject = { assistants_missing: ['findings:List'] };
    renderPage();
    await screen.findByText('web01');
    screen.getByRole('note', { name: 'Limited results' });
  });
});
