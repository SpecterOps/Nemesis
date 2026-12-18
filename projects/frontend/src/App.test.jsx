// @vitest-environment jsdom
// The MCP Actions page in the signed-in application: its menu entry, waiting-count badge and route follow
// mcp:ApproveActions in the active project.
import assert from 'node:assert/strict';
import { render, screen, within } from '@testing-library/react';
import { beforeEach, describe, it, vi } from 'vitest';

import App from './App';
import { useWaitingActionCount } from '@/components/McpActions/useWaitingActionCount';

// What the signed-in user holds in the active project
const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]) }));

vi.mock('@/contexts/AuthContext', () => {
  const user = { id: 'u1', username: 'analyst', permissions: [], projects: [{ id: 'id-red-team', name: 'red-team', permissions: [] }] };
  return {
    AuthProvider: (/** @type {{ children: import('react').ReactNode }} */ { children }) => children,
    useAuth: () => ({ status: 'signedIn', user, canSystem: () => false }),
    useCurrentUser: () => user,
  };
});
vi.mock('@/contexts/UserContext', () => ({
  UserProvider: (/** @type {{ children: import('react').ReactNode }} */ { children }) => children,
  useUser: () => {
    const can = (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n));
    return {
      username: 'analyst', projectId: 'id-red-team', projectName: 'red-team', activeProject: { id: 'id-red-team', name: 'red-team', permissions: me.held },
      can, canAny: (/** @type {string[]} */ ...names) => names.some((n) => me.held.includes(n)),
      canInSomeProject: can, canSystem: () => false,
    };
  },
}));
vi.mock('@/components/McpActions/useWaitingActionCount', () => ({ useWaitingActionCount: vi.fn(() => 4) }));
vi.mock('@/components/McpActions/McpActionsPage', () => ({ default: () => <h1>MCP actions page</h1> }));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [{ llm: false }, true] }));
vi.mock('@/hooks/useActiveContainers', async (importOriginal) => ({
  ...(await importOriginal()),
  useActiveContainers: () => 0,
}));
vi.mock('@/utils/hasura', () => ({ hasuraQuery: vi.fn(async () => ({ findings_aggregate: { aggregate: { count: 0 } } })), subscribeToChangeSignal: () => () => {} }));
vi.mock('@/components/shared/ProjectLifecycleBanner', () => ({ default: () => null }));

/** @param {string} path */
const renderAt = (path) => {
  window.history.pushState({}, '', path);
  return render(<App />);
};

const mainNav = () => screen.getByRole('navigation', { name: 'Main' });

beforeEach(() => {
  localStorage.clear();
  vi.mocked(useWaitingActionCount).mockClear();
  window.matchMedia ??= /** @type {typeof window.matchMedia} */ (/** @type {unknown} */ (() => ({
    matches: false, addEventListener() {}, removeEventListener() {},
  })));
});

describe('the MCP Actions page', () => {
  it('is in the menu, with the waiting count, for who holds mcp:ApproveActions in the active project', async () => {
    me.held = ['files:List', 'mcp:ApproveActions'];
    renderAt('/mcp-actions');
    await screen.findByRole('heading', { name: 'MCP actions page' });
    within(mainNav()).getByRole('button', { name: 'MCP Actions - 4 waiting' });
    assert.deepEqual(vi.mocked(useWaitingActionCount).mock.calls.at(-1), [true, 'id-red-team']);
  });

  it('is not in the menu, counts nothing, and refuses its address without it', async () => {
    me.held = ['files:List', 'findings:Triage', 'findings:Create'];
    renderAt('/mcp-actions');
    const denied = await screen.findByRole('alert');
    within(denied).getByRole('heading', { name: 'Access denied' });
    within(denied).getByText(/You don't have permission to view MCP actions/);
    assert.match(within(denied).getByRole('region', { name: 'Details' }).textContent ?? '', /mcp:ApproveActions in the project red-team/);
    assert.equal(screen.queryByRole('heading', { name: 'MCP actions page' }), null);
    assert.equal(within(mainNav()).queryByRole('button', { name: /MCP Actions/ }), null);
    assert.equal(vi.mocked(useWaitingActionCount).mock.calls.at(-1)?.[0], false);
  });
});
