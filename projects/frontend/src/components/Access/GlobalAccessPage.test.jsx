// @vitest-environment jsdom
// Settings › Global access grants: a Project and a System tab, each to those who hold its permission, the address naming the
// tab.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import GlobalAccessPage from './GlobalAccessPage';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const me = vi.hoisted(() => ({ system: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
    projects: [],
  }),
}));

const Where = () => <span data-testid="where">{useLocation().pathname}</span>;

/** @param {string} path */
const renderAt = (path) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes>
      <Route path="/settings/:section/:itemId?" element={<><GlobalAccessPage /><Where /></>} />
    </Routes>
  </MemoryRouter>,
);

beforeEach(() => {
  me.system = [];
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiJson).mockResolvedValue([]);
});

describe('Global access grants', () => {
  it('opens the tab its address names, and names the tab chosen', async () => {
    me.system = ['projects:ManageGlobalAccess', 'users:Manage'];
    renderAt('/settings/global-access/system');
    screen.getByRole('heading', { name: 'Global access grants' });
    assert.equal(screen.getByRole('tab', { name: 'System' }).getAttribute('aria-selected'), 'true');
    await screen.findByText('No one has been granted a system role.');
    await userEvent.click(screen.getByRole('tab', { name: 'Project' }));
    assert.equal(screen.getByTestId('where').textContent, '/settings/global-access/project');
    await screen.findByText('No one has access to every project.');
    const paths = vi.mocked(apiJson).mock.calls.map(([path]) => path);
    assert.ok(paths.includes('/api/global-project-access') && paths.includes('/api/system-access'));
  });

  it('shows only the tabs whose permission the user holds, the first when the address names none', async () => {
    me.system = ['users:Manage'];
    const { unmount } = renderAt('/settings/global-access');
    assert.deepEqual(screen.getAllByRole('tab').map((t) => t.textContent), ['System']);
    await screen.findByText('No one has been granted a system role.');
    assert.ok(!vi.mocked(apiJson).mock.calls.some(([path]) => String(path).startsWith('/api/global-project-access')));

    unmount();
    me.system = ['projects:ManageGlobalAccess'];
    renderAt('/settings/global-access/system');
    assert.deepEqual(screen.getAllByRole('tab').map((t) => t.textContent), ['Project']);
  });
});
