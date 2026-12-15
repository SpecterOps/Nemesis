// @vitest-environment jsdom
// A search result links to its file page only for who may open it (the page reads the file with files:List).
import assert from 'node:assert/strict';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import DocumentSearch from './DocumentSearch';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));
const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ can: (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n)) }),
}));

const ROW = {
  object_id: '00000000-0000-0000-0000-0000000000ab', chunk_number: 0, content: 'the password is here', file_name: 'notes.txt',
  path: 'C:/notes.txt', extension: 'txt', agent_id: 'a1', source: 'host1', timestamp: '2026-12-01T00:00:00Z',
};

const renderSearch = () => render(
  <MemoryRouter initialEntries={['/search?q=password']}><DocumentSearch /></MemoryRouter>,
);

beforeEach(() => {
  vi.mocked(apiFetch).mockImplementation(async () => new Response(JSON.stringify({ data: { search_documents: [ROW] } })));
});
afterEach(cleanup);

describe('DocumentSearch results', () => {
  it('link to the file with files:List', async () => {
    me.held = ['files:List'];
    renderSearch();
    assert.ok(await screen.findByRole('button', { name: 'notes.txt' }));
  });

  it('name the file without a link without files:List', async () => {
    me.held = [];
    renderSearch();
    assert.ok(await screen.findByRole('heading', { name: 'notes.txt' }));
    assert.equal(screen.queryByRole('button', { name: 'notes.txt' }), null);
  });
});
