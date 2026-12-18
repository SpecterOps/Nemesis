// @vitest-environment jsdom
// Moving between Settings sections: a list beside the section on a wide screen, a list page then the section on a
// narrow one.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import SettingsPage, { WIDE_QUERY } from './SettingsPage';

const screenSize = vi.hoisted(() => ({ wide: false }));

vi.mock('@/contexts/AuthContext', () => ({
  useCurrentUser: () => ({ id: 'u', username: 'operator', permissions: ['tokens:Manage'], has_password: true, projects: [] }),
}));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    projectName: 'red-team',
    can: () => false,
    canAny: () => false,
    canInSomeProject: () => false,
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => n === 'tokens:Manage'),
  }),
}));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [{ llm: false, monitoring: false }, true] }));
vi.mock('./sections/ProfileSection', () => ({
  ProfileSection: () => <h2>Profile section</h2>,
  ActiveProjectSection: () => null,
  PasswordSection: () => <h2>Password section</h2>,
}));
vi.mock('./sections/PreferencesSection', () => ({ default: () => null }));
vi.mock('@/components/Access/TokenList', () => ({ default: () => <h2>Token list</h2> }));
vi.mock('@/components/Access/CliLogins', () => ({ default: () => null }));

const Where = () => <span data-testid="where">{useLocation().pathname}</span>;

/** @param {string} path */
const renderAt = (path) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes>
      <Route path="/settings" element={<><SettingsPage /><Where /></>} />
      <Route path="/settings/:section/:itemId?/:tab?" element={<><SettingsPage /><Where /></>} />
    </Routes>
  </MemoryRouter>,
);

const where = () => screen.getByTestId('where').textContent;

beforeEach(() => {
  screenSize.wide = false;
  window.scrollTo = vi.fn();
  window.matchMedia = /** @type {typeof window.matchMedia} */ (/** @type {unknown} */ ((/** @type {string} */ query) => ({
    matches: query === WIDE_QUERY && screenSize.wide, addEventListener() {}, removeEventListener() {},
  })));
});

describe('Settings on a narrow screen', () => {
  it('lists every section under its group at /settings, with no section open', () => {
    renderAt('/settings');
    assert.equal(where(), '/settings');
    screen.getByRole('heading', { level: 1, name: 'Settings' });
    const nav = screen.getByRole('navigation', { name: 'Settings' });
    within(nav).getByRole('heading', { name: 'Your Account' });
    assert.deepEqual(within(nav).getAllByRole('button').map((b) => b.textContent), ['Profile', 'Password', 'API tokens', 'Projects', 'Version']);
    assert.equal(screen.queryByRole('heading', { name: 'Profile section' }), null);
    assert.equal(screen.queryByRole('combobox'), null);
  });

  it('opens a section from the list, at the top of the page', () => {
    renderAt('/settings');
    fireEvent.click(screen.getByRole('button', { name: 'API tokens' }));
    assert.equal(where(), '/settings/tokens');
    screen.getByRole('heading', { name: 'Token list' });
    assert.ok(vi.mocked(window.scrollTo).mock.calls.length > 0);
  });

  it('opens the first match of a search with Enter', () => {
    renderAt('/settings');
    const search = screen.getByRole('searchbox', { name: 'Search settings' });
    fireEvent.change(search, { target: { value: 'password' } });
    assert.deepEqual(within(screen.getByRole('navigation', { name: 'Settings' })).getAllByRole('button').map((b) => b.textContent), ['Password']);
    fireEvent.keyDown(search, { key: 'Enter' });
    assert.equal(where(), '/settings/password');
  });

  it('says when no section matches the search', () => {
    renderAt('/settings');
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search settings' }), { target: { value: 'zzz' } });
    screen.getByText('No settings match.');
  });

  it('shows a section with a link back to the list, and hides the list', () => {
    renderAt('/settings/password');
    screen.getByRole('heading', { name: 'Password section' });
    assert.equal(screen.queryByRole('navigation', { name: 'Settings' }), null);
    fireEvent.click(screen.getByRole('link', { name: 'Settings' }));
    assert.equal(where(), '/settings');
    screen.getByRole('button', { name: 'Password' });
  });

  it('goes back to the list for an unknown section', () => {
    renderAt('/settings/nonsense');
    assert.equal(where(), '/settings');
  });
});

describe('Settings on a wide screen', () => {
  beforeEach(() => {
    screenSize.wide = true;
  });

  it('opens the first section at /settings', () => {
    renderAt('/settings');
    assert.equal(where(), '/settings/profile');
    screen.getByRole('heading', { name: 'Profile section' });
  });

  it('shows the list beside the section, marking the open one, without scrolling', () => {
    renderAt('/settings/password');
    const nav = screen.getByRole('navigation', { name: 'Settings' });
    assert.equal(screen.queryByRole('link', { name: 'Settings' }), null);
    assert.equal(within(nav).getByRole('button', { name: 'Password' }).getAttribute('aria-current'), 'page');
    fireEvent.click(within(nav).getByRole('button', { name: 'Version' }));
    assert.equal(where(), '/settings/version');
    assert.equal(vi.mocked(window.scrollTo).mock.calls.length, 0);
  });

  it('goes to the first section for an unknown one', () => {
    renderAt('/settings/nonsense');
    assert.equal(where(), '/settings/profile');
  });
});
