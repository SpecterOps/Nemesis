// @vitest-environment jsdom
// A column's link (the originating file) shows only for who holds what it needs; others see the value as text. The
// page's default sort is nothing to reset.
import assert from 'node:assert/strict';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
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

describe('Reset sort & filters', () => {
  const COLUMNS = [{ field: 'name', label: 'Name' }, { field: 'size', label: 'Size', type: /** @type {const} */ ('int') }];

  it('shows only once the sort or filters differ from the default, and returns to the default sort', async () => {
    me.held = [];
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <HasuraTablePage table="t" columns={COLUMNS} defaultSort={{ field: 'size', desc: true }} label="Rows" emptyMessage="None" />
      </MemoryRouter>,
    );
    const size = () => /** @type {HTMLElement} */ (screen.getByRole('columnheader', { name: /^Size/ }));
    assert.equal(size().getAttribute('aria-sort'), 'descending');
    assert.equal(screen.queryByRole('button', { name: 'Reset sort & filters' }), null);

    await user.click(screen.getByRole('button', { name: 'Name' }));
    assert.equal(size().getAttribute('aria-sort'), 'none');
    await user.click(screen.getByRole('button', { name: 'Reset sort & filters' }));
    assert.equal(size().getAttribute('aria-sort'), 'descending');
    assert.equal(screen.queryByRole('button', { name: 'Reset sort & filters' }), null);

    // Clicking the default column flips its direction rather than leaving the rows unsorted
    await user.click(screen.getByRole('button', { name: 'Size' }));
    assert.equal(size().getAttribute('aria-sort'), 'ascending');
    await user.click(screen.getByRole('button', { name: 'Size' }));
    assert.equal(size().getAttribute('aria-sort'), 'descending');

    await user.type(screen.getByPlaceholderText('Search all columns'), 'x');
    screen.getByRole('button', { name: 'Reset sort & filters' });
  });
});
