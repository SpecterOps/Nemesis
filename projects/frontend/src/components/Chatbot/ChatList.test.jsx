// @vitest-environment jsdom
// The side panel of chats: the user's chats in the active project, paging, opening, deleting, and the project switch.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import { json, routeApi, summary, urlOf } from './chatTestSupport.jsx';
import ChatList, { PAGE_SIZE } from './ChatList';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));

/** @type {Record<string, (url: string, init?: RequestInit) => Response | Promise<Response>>} */
let api;
const onNew = vi.fn();
const onDeleted = vi.fn();

/** @param {{ projectId?: string, activeId?: string, refresh?: number }} [props] */
const list = ({ projectId = 'p1', activeId = undefined, refresh = 0 } = {}) => (
  <MemoryRouter><ChatList projectId={projectId} activeId={activeId} refresh={refresh} onNew={onNew} onDeleted={onDeleted} /></MemoryRouter>
);

const requested = () => vi.mocked(apiFetch).mock.calls.map(([u]) => urlOf(u)).filter((u) => u.startsWith('/api/chat/sessions?'));

beforeEach(() => {
  onNew.mockReset();
  onDeleted.mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  api = {
    'GET /api/chat/sessions': () => json(200, { sessions: [summary('a', 'Alpha'), summary('b', ''), summary('c', 'Gamma')] }),
  };
  routeApi(apiFetch, api);
});

describe('the list', () => {
  it('lists the chats in the order the service gave, each linking to its address, the open one marked', async () => {
    render(list({ activeId: 'c' }));
    const links = await screen.findAllByRole('link');
    assert.deepEqual(links.map((l) => l.getAttribute('href')), ['/chatbot/a', '/chatbot/b', '/chatbot/c']);
    within(links[1]).getByText('New chat');
    assert.equal(links[2].getAttribute('aria-current'), 'page');
    assert.equal(links[0].getAttribute('aria-current'), null);
    assert.match(requested()[0], /limit=30&offset=0/);
  });

  it('says when there are none', async () => {
    api['GET /api/chat/sessions'] = () => json(200, { sessions: [] });
    routeApi(apiFetch, api);
    render(list());
    await screen.findByText('No chats in this project yet.');
  });

  it('shows a failure to load, not an empty list', async () => {
    api['GET /api/chat/sessions'] = () => json(500, { detail: 'down' });
    routeApi(apiFetch, api);
    render(list());
    await screen.findByText(/Couldn.t load your chats/);
    assert.equal(screen.queryByText('No chats in this project yet.'), null);
  });

  it('asks for a new chat', async () => {
    const user = userEvent.setup();
    render(list());
    await user.click(screen.getByRole('button', { name: 'New chat' }));
    assert.equal(onNew.mock.calls.length, 1);
  });

  it('pages: Show more appends the next page, and goes when a page comes up short', async () => {
    const page = (/** @type {number} */ from, /** @type {number} */ n) => Array.from({ length: n }, (_, i) => summary(`c${from + i}`, `Chat ${from + i}`));
    api['GET /api/chat/sessions'] = (url) => json(200, { sessions: url.includes('offset=0') ? page(0, PAGE_SIZE) : page(PAGE_SIZE, 2) });
    routeApi(apiFetch, api);
    const user = userEvent.setup();
    render(list());
    await screen.findByText('Chat 0');
    await user.click(screen.getByRole('button', { name: 'Show more' }));
    await screen.findByText(`Chat ${PAGE_SIZE + 1}`);
    assert.equal(screen.getAllByRole('link').length, PAGE_SIZE + 2);
    assert.match(requested()[1], new RegExp(`offset=${PAGE_SIZE}`));
    assert.equal(screen.queryByRole('button', { name: 'Show more' }), null);
  });

  it('reloads when refreshed, keeping as many chats as are shown', async () => {
    const { rerender } = render(list());
    await screen.findByText('Alpha');
    rerender(list({ refresh: 1 }));
    await waitFor(() => assert.equal(requested().length, 2));
  });
});

describe('the project switch', () => {
  it('shows the other project chats, none of the first while they load', async () => {
    let release = () => {};
    const { rerender } = render(list());
    await screen.findByText('Alpha');
    api['GET /api/chat/sessions'] = () => new Promise((resolve) => {
      release = () => resolve(json(200, { sessions: [summary('z', 'Other project chat')] }));
    });
    routeApi(apiFetch, api);
    rerender(list({ projectId: 'p2' }));
    await waitFor(() => assert.equal(screen.queryByText('Alpha'), null));
    release();
    await screen.findByText('Other project chat');
    assert.equal(requested().length, 2);
  });
});

describe('deleting', () => {
  /** @param {string} title */
  const clickDelete = async (title) => {
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: `Delete chat ${title}` }));
    return { user, dialog: await screen.findByRole('dialog') };
  };

  it('asks first, and cancelling deletes nothing', async () => {
    render(list());
    const { user, dialog } = await clickDelete('Alpha');
    within(dialog).getByText('Delete this chat?');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    assert.equal(vi.mocked(apiFetch).mock.calls.some(([, i]) => i?.method === 'DELETE'), false);
    screen.getByText('Alpha');
  });

  it('deletes the chat once confirmed, drops it from the list and tells the page', async () => {
    api['DELETE /api/chat/sessions/a'] = () => json(200, { deleted: true, id: 'a' });
    routeApi(apiFetch, api);
    render(list());
    const { user, dialog } = await clickDelete('Alpha');
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await waitFor(() => assert.equal(screen.queryByText('Alpha'), null));
    assert.deepEqual(onDeleted.mock.calls, [['a']]);
    screen.getByText('Gamma');
  });

  it('keeps the chat and says why when a turn is still running (409)', async () => {
    api['DELETE /api/chat/sessions/a'] = () => json(409, { detail: 'running', code: 'turn_in_progress' });
    routeApi(apiFetch, api);
    render(list());
    const { user, dialog } = await clickDelete('Alpha');
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await screen.findByText(/still answering a message/);
    screen.getByText('Alpha');
    assert.equal(onDeleted.mock.calls.length, 0);
  });

  it('forgets a chat that is already gone (404)', async () => {
    api['DELETE /api/chat/sessions/a'] = () => json(404, { detail: 'gone', code: 'not_found' });
    routeApi(apiFetch, api);
    render(list());
    const { user, dialog } = await clickDelete('Alpha');
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await waitFor(() => assert.equal(screen.queryByText('Alpha'), null));
    assert.deepEqual(onDeleted.mock.calls, [['a']]);
  });

  it('shows another failure and keeps the chat', async () => {
    api['DELETE /api/chat/sessions/a'] = () => json(500, { detail: 'database down' });
    routeApi(apiFetch, api);
    render(list());
    const { user, dialog } = await clickDelete('Alpha');
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await screen.findByText(/Couldn.t delete the chat/);
    screen.getByText('Alpha');
  });
});
