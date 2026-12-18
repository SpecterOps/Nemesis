// @vitest-environment jsdom
// "Ask the chatbot" on a file's or finding's page: shown to those who may chat where the LLM services run, and it
// starts a chat with that object as its context.
import assert from 'node:assert/strict';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import AskChatbotButton from './AskChatbotButton';
import { bodyOf, chat, json, routeApi } from './chatTestSupport.jsx';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));
const me = vi.hoisted(() => ({ permissions: new Set(['assistants:Chat']), llm: true }));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => ({ can: (/** @type {string[]} */ ...names) => names.every((n) => me.permissions.has(n)) }) }));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [{ llm: me.llm, monitoring: false }, true] }));

const Chat = () => {
  const location = useLocation();
  return <p>CHAT {location.pathname} {JSON.stringify(location.state)}</p>;
};

/** @param {import('react').ComponentProps<typeof AskChatbotButton>} props */
function renderButton(props) {
  const user = userEvent.setup();
  render(
    <MemoryRouter initialEntries={['/page']}>
      <Routes>
        <Route path="/page" element={<AskChatbotButton {...props} />} />
        <Route path="/chatbot/:id" element={<Chat />} />
      </Routes>
    </MemoryRouter>,
  );
  return { user };
}

beforeEach(() => {
  me.permissions = new Set(['assistants:Chat']);
  me.llm = true;
  vi.spyOn(console, 'error').mockImplementation(() => {});
  routeApi(apiFetch, { 'POST /api/chat/sessions': () => json(201, chat({ id: 'new1', messages: [] })) });
});

describe('Ask the chatbot', () => {
  it('creates a chat with the file as its context and opens it, naming the file in its header', async () => {
    const { user } = renderButton({ kind: 'file', id: '3f6c1c9e-0000-4000-8000-000000000001', label: 'secrets.txt' });
    await user.click(screen.getByRole('button', { name: 'Ask the chatbot' }));
    await screen.findByText(/CHAT \/chatbot\/new1/);
    screen.getByText(/"contextLabel":"secrets.txt"/);
    const call = vi.mocked(apiFetch).mock.calls[0];
    assert.equal(call[0], '/api/chat/sessions');
    assert.deepEqual(bodyOf(call[1]), { context: { kind: 'file', id: '3f6c1c9e-0000-4000-8000-000000000001' } });
  });

  it('creates a chat with the finding number as context', async () => {
    const { user } = renderButton({ kind: 'finding', id: 42 });
    await user.click(screen.getByRole('button', { name: 'Ask the chatbot' }));
    await screen.findByText(/CHAT \/chatbot\/new1/);
    assert.deepEqual(bodyOf(vi.mocked(apiFetch).mock.calls[0][1]), { context: { kind: 'finding', id: 42 } });
  });

  it('is not shown without assistants:Chat in the project', () => {
    me.permissions = new Set();
    renderButton({ kind: 'file', id: 'f' });
    assert.equal(screen.queryByRole('button', { name: 'Ask the chatbot' }), null);
  });

  it('is not shown where the LLM services are off', () => {
    me.llm = false;
    renderButton({ kind: 'file', id: 'f' });
    assert.equal(screen.queryByRole('button', { name: 'Ask the chatbot' }), null);
  });

  it('shows why a chat could not be started, and stays', async () => {
    routeApi(apiFetch, { 'POST /api/chat/sessions': () => json(409, { detail: 'paused', code: 'unavailable' }) });
    const { user } = renderButton({ kind: 'file', id: 'f' });
    await user.click(screen.getByRole('button', { name: 'Ask the chatbot' }));
    await screen.findByText(/disabled or paused/);
    await waitFor(() => assert.equal(screen.getByRole('button', { name: 'Ask the chatbot' }).hasAttribute('disabled'), false));
  });

  it('shows a failure that is not a refusal', async () => {
    routeApi(apiFetch, { 'POST /api/chat/sessions': () => json(500, { detail: 'boom' }) });
    const { user } = renderButton({ kind: 'file', id: 'f' });
    await user.click(screen.getByRole('button', { name: 'Ask the chatbot' }));
    await screen.findByText(/Couldn.t start a chat/);
  });
});
