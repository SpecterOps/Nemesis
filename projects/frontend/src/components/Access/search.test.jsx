// @vitest-environment jsdom
// The search above the access lists: every word must match one of a row's texts, ignoring case.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, vi } from 'vitest';

import { useState } from 'react';

import { matchesSearch, NoMatches, PickList, SearchBox, useSearch } from './shared';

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

describe('PickList', () => {
  const MANY = Array.from({ length: 500 }, (_, i) => ({
    id: `u${i}`, name: `user${i}`, detail: 'User', label: `user${i}`, search: [`user${i}`],
  }));

  /** @param {{ onPicked: (ids: string[]) => void }} props */
  const Picker = ({ onPicked }) => {
    const [picked, setPicked] = useState(/** @type {string[]} */ ([]));
    return (
      <PickList
        label="Search people" placeholder="Search…" empty="No one to pick." items={MANY} picked={picked}
        onChange={(ids) => { setPicked(ids); onPicked(ids); }}
      />
    );
  };

  it('focuses its search, scrolls a long list on its own, and narrows and ticks', async () => {
    const onPicked = vi.fn();
    render(<Picker onPicked={onPicked} />);
    const search = screen.getByRole('searchbox', { name: 'Search people' });
    assert.equal(document.activeElement, search);
    // Every one is there, in a list of bounded height that scrolls, the search staying above it
    const list = screen.getByRole('list', { name: '500 to pick from' });
    assert.equal(list.querySelectorAll('li').length, 500);
    assert.match(list.className, /max-h-\S+/);
    assert.match(list.className, /overflow-y-auto/);
    assert.ok(!list.contains(search));
    await userEvent.type(search, 'user42');
    assert.deepEqual(screen.getAllByRole('checkbox').map((box) => box.getAttribute('aria-label')), ['user42', 'user420', 'user421', 'user422', 'user423', 'user424', 'user425', 'user426', 'user427', 'user428', 'user429']);
    await userEvent.click(screen.getByRole('checkbox', { name: 'user42' }));
    assert.deepEqual(onPicked.mock.lastCall?.[0], ['u42']);
  });

  it('chooses one with SINGLE, marking it, each with its description clamped and whole on hover, without the focus', async () => {
    const long = 'A description long enough to need more than two lines in the list, '.repeat(4);
    const items = [
      { id: 'r1', name: 'Operator', detail: long, label: 'Operator', search: ['Operator', long] },
      { id: 'r2', name: 'Lead', detail: 'Everything', label: 'Lead', search: ['Lead', 'Everything'] },
    ];
    const onChange = vi.fn();
    const { rerender } = render(
      <PickList single focus={false} label="Search roles" placeholder="Search…" empty="None." items={items} picked={[]} onChange={onChange} />,
    );
    assert.notEqual(document.activeElement, screen.getByRole('searchbox', { name: 'Search roles' }));
    const detail = screen.getByText(long.trim());
    assert.equal(detail.getAttribute('title'), long);
    assert.match(detail.className, /line-clamp-2/);
    await userEvent.click(screen.getByRole('radio', { name: 'Lead' }));
    assert.deepEqual(onChange.mock.lastCall?.[0], ['r2']);
    rerender(<PickList single focus={false} label="Search roles" placeholder="Search…" empty="None." items={items} picked={['r2']} onChange={onChange} />);
    const lead = /** @type {HTMLInputElement} */ (screen.getByRole('radio', { name: 'Lead' }));
    assert.equal(lead.checked, true);
    assert.match(/** @type {HTMLElement} */ (lead.closest('li')).className, /bg-blue-50/);
  });

  it('says so when there is nothing to pick', () => {
    render(<PickList label="Search people" placeholder="Search…" empty="No one to pick." items={[]} picked={[]} onChange={() => {}} />);
    screen.getByText('No one to pick.');
    assert.equal(screen.queryByRole('searchbox'), null);
  });
});
