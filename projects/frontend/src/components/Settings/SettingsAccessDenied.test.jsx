// @vitest-environment jsdom
// A Settings section reached by its address without the permission it needs: access denied, naming the permission.
import assert from 'node:assert/strict';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import SettingsPage from './SettingsPage';

const me = vi.hoisted(() => ({
  system: /** @type {string[]} */ ([]),
  project: /** @type {string[]} */ ([]),
  llm: true,
}));

vi.mock('@/contexts/AuthContext', () => ({
  useCurrentUser: () => ({ id: 'u', username: 'operator', permissions: me.system, has_password: true, projects: [] }),
}));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    projectName: 'red-team',
    can: (/** @type {string[]} */ ...names) => names.every((n) => me.project.includes(n)),
    canAny: (/** @type {string[]} */ ...names) => names.some((n) => me.project.includes(n)),
    canInSomeProject: (/** @type {string[]} */ ...names) => names.every((n) => me.project.includes(n)),
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
  }),
}));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [{ llm: me.llm, monitoring: false }, true] }));
vi.mock('./sections/ProfileSection', () => ({
  ProfileSection: () => <h2>Profile section</h2>,
  ActiveProjectSection: () => null,
  PasswordSection: () => null,
}));
vi.mock('./sections/PreferencesSection', () => ({ default: () => null }));
vi.mock('@/components/Access/GlobalAccessPage', () => ({ default: () => <h2>Global access grants section</h2> }));

const Where = () => <span data-testid="where">{useLocation().pathname}</span>;

/** @param {string} path */
const renderAt = (path) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes>
      <Route path="/settings/:section/:itemId?/:tab?" element={<><SettingsPage /><Where /></>} />
    </Routes>
  </MemoryRouter>,
);

beforeEach(() => {
  // A wide screen: the category list beside the section
  window.matchMedia = /** @type {typeof window.matchMedia} */ (/** @type {unknown} */ (() => ({
    matches: true, addEventListener() {}, removeEventListener() {},
  })));
  me.system = [];
  me.project = ['files:List', 'findings:List'];
  me.llm = true;
});

describe('a Settings section without its permission', () => {
  it('tells an operator access to Global access grants is denied, and which permissions open it', () => {
    renderAt('/settings/global-access');
    const denied = screen.getByRole('alert');
    within(denied).getByRole('heading', { name: 'Access denied' });
    within(denied).getByText(/You don't have permission to view Global access grants/);
    const details = within(denied).getByRole('region', { name: 'Details' });
    assert.deepEqual(within(details).getAllByRole('listitem').map((li) => li.textContent), [
      'projects:ManageGlobalAccess through a system role',
      'users:Manage through a system role',
    ]);
    within(details).getByText(/Ask an administrator/);
    assert.equal(screen.queryByRole('heading', { name: 'Global access grants section' }), null);
    // The address stays: no redirect away from what was asked for
    assert.equal(screen.getByTestId('where').textContent, '/settings/global-access');
  });

  it('names the one permission a section needs', () => {
    renderAt('/settings/accounts');
    const details = screen.getByRole('region', { name: 'Details' });
    assert.match(details.textContent ?? '', /Requires the permission users:Manage through a system role\./);
  });

  it('names a project permission in the active project', () => {
    renderAt('/settings/agents');
    const details = screen.getByRole('region', { name: 'Details' });
    assert.match(details.textContent ?? '', /assistants:RunAnalysis in the project red-team/);
    assert.match(details.textContent ?? '', /system:Read through a system role/);
    within(details).getByText(/project's manager/);
  });

  it('opens the section for who holds one of its permissions', () => {
    me.system = ['users:Manage'];
    renderAt('/settings/global-access');
    screen.getByRole('heading', { name: 'Global access grants section' });
    assert.equal(screen.queryByRole('alert'), null);
  });

  it("goes to the first section for an address naming no section, or one the deployment doesn't have", () => {
    const { unmount } = renderAt('/settings/nonsense');
    assert.equal(screen.getByTestId('where').textContent, '/settings/profile');
    assert.equal(screen.queryByRole('alert'), null);
    unmount();

    me.llm = false;
    renderAt('/settings/connectors');
    assert.equal(screen.getByTestId('where').textContent, '/settings/profile');
    assert.equal(screen.queryByRole('alert'), null);
  });
});
