// @vitest-environment jsdom
// The chatbot against a stubbed API: a reply still streaming stops when the user leaves or clears the conversation.
import assert from 'node:assert/strict';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import ChatbotPage from './ChatbotPage';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));
const me = vi.hoisted(() => ({
  activeProject: /** @type {{ assistants_missing: string[] } | undefined} */ ({ assistants_missing: [] }),
  system: ['settings:Manage', 'system:Read'],
  canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
}));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => me }));

/** The signal of the last reply request, once one is made */
let replySignal = /** @type {AbortSignal | null} */ (null);

beforeEach(() => {
  localStorage.clear();
  me.activeProject = { assistants_missing: [] };
  me.system = ['settings:Manage', 'system:Read'];
  // The stub serves no spend data or prompt; the page logs that and carries on
  vi.spyOn(console, 'error').mockImplementation(() => {});
  replySignal = null;
  vi.mocked(apiFetch).mockImplementation(async (url, init) => {
    if (url !== '/api/chatbot/stream') return new Response('{}', { status: 404 });
    const signal = /** @type {AbortSignal} */ (init?.signal);
    replySignal = signal;
    // A reply that sends its first words and then keeps streaming until aborted, as fetch's body does
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('Thinking'));
        signal.addEventListener('abort', () => controller.error(new DOMException('Aborted', 'AbortError')));
      },
    });
    return new Response(body);
  });
});

/** Render the page and ask a question; resolves once the reply has started streaming */
async function askQuestion() {
  const user = userEvent.setup();
  const view = render(<ChatbotPage />);
  await user.type(screen.getByPlaceholderText('Ask a question about your data...'), 'Which hosts have SSH keys?{Enter}');
  await screen.findByText('Thinking');
  return { user, view };
}

describe('a reply still streaming', () => {
  it('stops when the user leaves the page', async () => {
    const { view } = await askQuestion();
    assert.equal(replySignal?.aborted, false);
    view.unmount();
    assert.equal(replySignal?.aborted, true);
  });

  it('stops when the user clears the conversation, which stays empty', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const { user } = await askQuestion();
    await user.click(screen.getByRole('button', { name: /Clear History/ }));
    assert.equal(replySignal?.aborted, true);
    await waitFor(() => assert.equal(screen.queryByText('Thinking'), null));
    assert.equal(screen.queryByText('Which hosts have SSH keys?'), null);
    // An abort is not an error to show
    assert.ok(!screen.queryByText(/Aborted/), 'the abort is shown as an error');
  });
});

describe('a reply that fails', () => {
  it("shows web-api's explanation in plain words, with the details on request", async () => {
    vi.mocked(apiFetch).mockImplementation(async (url) =>
      url === '/api/chatbot/stream'
        ? Response.json({ detail: 'The LLM service is not running', details: 'ConnectError: litellm:4000' }, { status: 503 })
        : new Response('{}', { status: 404 }),
    );
    const user = userEvent.setup();
    render(<ChatbotPage />);
    await user.type(screen.getByPlaceholderText('Ask a question about your data...'), 'Which hosts have SSH keys?{Enter}');
    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /Couldn't get an answer from the chatbot\. The LLM service is not running\./);
    assert.match(alert.textContent ?? '', /ConnectError: litellm:4000/);
  });
});

describe('what the chatbot can read', () => {
  it('warns before a conversation that the answers leave out what the user can\'t read', () => {
    me.activeProject = { assistants_missing: ['credentials:ViewDpapi', 'findings:List'] };
    render(<ChatbotPage />);
    const note = screen.getByRole('note', { name: 'Limited results' });
    assert.match(note.textContent ?? '', /The chatbot can read only what you can, so results will be limited/);
    assert.match(note.textContent ?? '', /view DPAPI data \(credentials:ViewDpapi\)/);
    assert.match(note.textContent ?? '', /list findings \(findings:List\)/);
  });

  it('says nothing when the user can read everything it reads', () => {
    render(<ChatbotPage />);
    assert.equal(screen.queryByRole('note', { name: 'Limited results' }), null);
  });
});

describe('the spend', () => {
  const spendCalls = () => vi.mocked(apiFetch).mock.calls.filter(([url]) => url === '/api/agents/spend-data').length;

  /** Ask a question and let its reply end (the server answers with a short, finished reply) */
  async function askAndFinish() {
    vi.mocked(apiFetch).mockImplementation(async (url) =>
      url === '/api/chatbot/stream' ? new Response('All done') : new Response('{}', { status: 404 }));
    const user = userEvent.setup();
    render(<ChatbotPage />);
    await user.type(screen.getByPlaceholderText('Ask a question about your data...'), 'Which hosts have SSH keys?{Enter}');
    await screen.findByText('All done');
  }

  it('is read again after a reply by those who may read it (system:Read)', async () => {
    await askAndFinish();
    await waitFor(() => assert.equal(spendCalls(), 2));
  });

  it('is never read without system:Read, also not after a reply', async () => {
    me.system = ['settings:Manage'];
    await askAndFinish();
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(spendCalls(), 0);
  });
});
