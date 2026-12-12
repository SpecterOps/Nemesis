// @vitest-environment jsdom
// The search above the access lists: every word must match one of a row's texts, ignoring case.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it } from 'vitest';

import { matchesSearch, NoMatches, SearchBox, useSearch } from './shared';

const ROWS = [
  { name: 'Lee', email: 'lee@example.com', role: 'Operator' },
  { name: 'Kim', email: null, role: 'Admin' },
];
/** @param {typeof ROWS[number]} r */
const fields = (r) => [r.name, r.email, r.role];

describe('matchesSearch', () => {
  it('matches every row for an empty query, and rows holding every word of one otherwise', () => {
    assert.equal(matchesSearch('  ', ROWS[1], fields), true);
    assert.equal(matchesSearch('OPER', ROWS[0], fields), true);
    assert.equal(matchesSearch('lee operator', ROWS[0], fields), true);
    assert.equal(matchesSearch('lee admin', ROWS[0], fields), false);
    assert.equal(matchesSearch('example', ROWS[1], fields), false);
  });
});

const List = () => {
  const search = useSearch(ROWS, fields);
  return (
    <>
      <SearchBox label="Search accounts" query={search.query} onChange={search.setQuery} shown={search.shown.length} total={ROWS.length} />
      {search.query.trim() && search.shown.length === 0 && <NoMatches query={search.query} />}
      <ul>{search.shown.map((r) => <li key={r.name}>{r.name}</li>)}</ul>
    </>
  );
};

describe('SearchBox', () => {
  it('narrows the list as one types, counts the matches, and clears with its button or Escape', async () => {
    render(<List />);
    const box = screen.getByRole('searchbox', { name: 'Search accounts' });
    assert.equal(screen.queryByRole('status'), null);
    await userEvent.type(box, 'adm');
    assert.deepEqual(screen.getAllByRole('listitem').map((li) => li.textContent), ['Kim']);
    assert.equal(screen.getByRole('status').textContent, '1 of 2');
    await userEvent.click(screen.getByRole('button', { name: 'Clear the search' }));
    assert.equal(screen.getAllByRole('listitem').length, 2);
    await userEvent.type(box, 'nobody');
    screen.getByText('Nothing matches “nobody”.');
    await userEvent.keyboard('{Escape}');
    assert.equal(/** @type {HTMLInputElement} */ (box).value, '');
  });
});
