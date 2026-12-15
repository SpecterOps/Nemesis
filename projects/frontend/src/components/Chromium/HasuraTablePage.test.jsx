// @vitest-environment jsdom
// A column's link (the originating file) shows only for who holds what it needs; others see the value as text.
import assert from 'node:assert/strict';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, it, vi } from 'vitest';

import HasuraTablePage from './HasuraTablePage';
import { OBJECT_ID_COLUMN } from './tableColumns';

const OBJECT_ID = '00000000-0000-0000-0000-0000000000ab';
vi.mock('./useHasuraTable', async (importOriginal) => ({
  ...(await importOriginal()),
  useHasuraTable: () => ({ records: [{ id: 1, originating_object_id: OBJECT_ID }], totalCount: 1, isLoading: false, error: null }),
}));
const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ can: (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n)) }),
}));

const renderTable = () => render(
  <MemoryRouter>
    <HasuraTablePage table="t" columns={[OBJECT_ID_COLUMN]} defaultSort={{ field: 'id', desc: true }} label="Rows" emptyMessage="None" />
  </MemoryRouter>,
);

afterEach(cleanup);

describe('the Object ID column', () => {
  it('links to the file with files:List', () => {
    me.held = ['files:List'];
    renderTable();
    assert.equal(screen.getByRole('link', { name: OBJECT_ID }).getAttribute('href'), `/files/${OBJECT_ID}`);
  });

  it('shows the id without a link without files:List', () => {
    me.held = [];
    renderTable();
    screen.getByText(OBJECT_ID);
    assert.equal(screen.queryByRole('link', { name: OBJECT_ID }), null);
  });
});
