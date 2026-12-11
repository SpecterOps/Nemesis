// @vitest-environment jsdom
// The dashboard is every user's landing page: each part is shown, and asked of the server, only with the permission
// behind its data.
import assert from 'node:assert/strict';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import StatsOverview from './StatsOverview';
import { useWaitingActionCount } from '@/components/McpActions/useWaitingActionCount';
import { apiFetch, apiJson } from '@/utils/api';

// What the signed-in user holds: in the active project, and in their system role
const me = vi.hoisted(() => ({
  held: /** @type {string[]} */ ([]),
  system: /** @type {string[]} */ ([]),
  hasProject: true,
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)) }),
}));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => {
    const can = (/** @type {string[]} */ ...names) => me.hasProject && names.every((n) => me.held.includes(n));
    return {
      projectId: me.hasProject ? 'id-red-team' : '',
      activeProject: me.hasProject
        ? { id: 'id-red-team', name: 'red-team', phase: 'active', ends_at: '2030-01-02T00:00:00Z', access_ends_at: '2029-06-01T00:00:00Z', permissions: me.held }
        : undefined,
      can,
      canInSomeProject: can,
    };
  },
}));
vi.mock('@/components/shared/ProjectSelect', () => ({ ActiveProjectSelect: () => null }));
vi.mock('@/components/McpActions/useWaitingActionCount', () => ({ useWaitingActionCount: vi.fn(() => 3) }));
vi.mock('@/utils/api', () => ({
  apiJson: vi.fn(async (/** @type {string} */ path) => {
    if (path === '/api/reports/dashboard-stats') return { files: { total: 5, submitted: 2 }, triage: {} };
    return {};
  }),
  apiFetch: vi.fn(async () => ({
    ok: true,
    json: async () => ({
      data: {
        titus_findings: { aggregate: { count: 0 } },
        yara_findings: { aggregate: { count: 0 } },
        findings_aggregate: { aggregate: { count: 0 } },
        yara_rules_aggregate: { aggregate: { count: 0 } },
        files_enriched: [],
      },
    }),
  })),
  httpError: vi.fn(),
}));

const asked = () => vi.mocked(apiJson).mock.calls.map(([path]) => path);
/** @param {string} name */
const section = (name) => screen.queryByRole('heading', { name, level: 2 }) ?? screen.queryByRole('heading', { name, level: 3 });

beforeEach(() => {
  me.held = [];
  me.system = [];
  me.hasProject = true;
  vi.mocked(apiJson).mockClear();
  vi.mocked(apiFetch).mockClear();
  vi.mocked(useWaitingActionCount).mockClear();
});
afterEach(cleanup);

describe('the dashboard', () => {
  it('shows someone without any of its data the project and a note, and asks the server nothing', async () => {
    me.held = ['project:View', 'project:ManageMembers'];
    render(<StatsOverview />);
    const summary = screen.getByTestId('project-summary');
    assert.match(summary.textContent ?? '', /red-team/);
    assert.match(summary.textContent ?? '', /Active/);
    assert.match(summary.textContent ?? '', /Your access ends/);
    screen.getByText(/doesn't include its files, findings or processing figures/);
    for (const name of ['Files Overview', 'Findings Overview', 'Enrichment Overview', 'Running Enrichment Workflows', 'Failed Workflows']) {
      assert.equal(section(name), null, name);
    }
    assert.equal(screen.queryByText('MCP Actions Waiting'), null);
    assert.equal(screen.queryByText(/Last updated|Updating/), null);
    await Promise.resolve();
    assert.deepEqual(asked(), []);
    assert.equal(vi.mocked(apiFetch).mock.calls.length, 0);
    assert.deepEqual(vi.mocked(useWaitingActionCount).mock.calls.at(-1), [false, 'id-red-team']);
  });

  it('shows the files and the workflows with files:List, not the findings or the queues', async () => {
    me.held = ['files:List'];
    render(<StatsOverview />);
    assert.ok(section('Files Overview'));
    assert.ok(section('Enrichment Overview'));
    assert.ok(section('Running Enrichment Workflows'));
    assert.ok(section('Failed Workflows'));
    assert.equal(section('Findings Overview'), null);
    assert.equal(section('Enrichment Queues'), null);
    await waitFor(() => assert.ok(asked().includes('/api/workflows/failed')));
    assert.ok(asked().includes('/api/reports/dashboard-stats'));
    assert.ok(asked().includes('/api/workflows/status'));
    assert.equal(asked().includes('/api/queues'), false);
  });

  it('shows only the findings with findings:List, and asks for no workflows', async () => {
    me.held = ['findings:List'];
    render(<StatsOverview />);
    assert.ok(section('Findings Overview'));
    assert.equal(section('Files Overview'), null);
    assert.equal(section('Enrichment Overview'), null);
    assert.equal(section('Failed Workflows'), null);
    // The rules are read with files:View in some project
    assert.equal(screen.queryByText('Enabled Yara Rules'), null);
    await waitFor(() => assert.deepEqual(asked(), ['/api/reports/dashboard-stats']));
  });

  it('shows the queues alone to who only reads the system', async () => {
    me.system = ['system:Read'];
    render(<StatsOverview />);
    assert.ok(section('Enrichment Overview'));
    assert.ok(section('Enrichment Queues'));
    assert.equal(screen.queryByText('Active Workflows'), null);
    assert.equal(section('Files Overview'), null);
    assert.equal(section('Failed Workflows'), null);
    assert.equal(section('Running Enrichment Workflows'), null);
    await waitFor(() => assert.deepEqual(asked(), ['/api/queues']));
  });

  it('shows the waiting MCP actions to who approves them', () => {
    me.held = ['mcp:ApproveActions'];
    render(<StatsOverview />);
    screen.getByText('MCP Actions Waiting');
    screen.getByText('3');
    assert.deepEqual(vi.mocked(useWaitingActionCount).mock.calls.at(-1), [true, 'id-red-team']);
    assert.equal(screen.queryByText(/doesn't include its files/), null);
  });

  it('tells someone without a project to ask for access', () => {
    me.hasProject = false;
    render(<StatsOverview />);
    screen.getByText('You have no access to a project yet. Ask a project manager for access.');
    assert.equal(screen.queryByTestId('project-summary'), null);
  });
});
