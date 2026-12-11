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
vi.mock('@/utils/data', async (importOriginal) => ({
  ...(await importOriginal()),
  tableCount: vi.fn(async () => 0),
}));
vi.mock('@/utils/changes', async (importOriginal) => ({
  ...(await importOriginal()),
  onChangesOf: () => () => {},
  subscribeToChanges: () => () => {},
}));
vi.mock('@/components/shared/ProjectLifecycleBanner', () => ({ default: () => null }));
vi.mock('@/components/Access/ProjectsTab', () => ({ default: () => <h1>Projects page</h1> }));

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
    await screen.findByText("You don't have access to MCP actions in this project. Ask its project manager.");
    assert.equal(screen.queryByRole('heading', { name: 'MCP actions page' }), null);
    assert.equal(within(mainNav()).queryByRole('button', { name: /MCP Actions/ }), null);
    assert.equal(vi.mocked(useWaitingActionCount).mock.calls.at(-1)?.[0], false);
  });
});

describe('the Projects page', () => {
  it('is in the menu just above Settings, and opens at /projects', async () => {
    me.held = ['files:List'];
    renderAt('/projects');
    await screen.findByRole('heading', { name: 'Projects page' });
    const labels = within(screen.getByRole('navigation', { name: 'Utility' })).getAllByRole('button').map((b) => b.getAttribute('aria-label') ?? b.textContent);
    const at = labels.findIndex((l) => /^Projects/.test(l ?? ''));
    assert.ok(at >= 0 && /^Settings/.test(labels[at + 1] ?? ''), JSON.stringify(labels));
  });

  it("serves a project's page at /projects/<id>", async () => {
    renderAt('/projects/id-red-team');
    await screen.findByRole('heading', { name: 'Projects page' });
  });

  it('takes the old Settings addresses to the project pages', async () => {
    renderAt('/settings/projects?open=id-red-team');
    await screen.findByRole('heading', { name: 'Projects page' });
    assert.equal(window.location.pathname, '/projects/id-red-team');
  });
});
