// @vitest-environment jsdom
// The dashboard is every user's landing page: each part is shown, and asked of the server, only with the permission
// behind its data.
import assert from 'node:assert/strict';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import StatsOverview from './StatsOverview';
import { useWaitingActionCount } from '@/components/McpActions/useWaitingActionCount';
import { apiJson } from '@/utils/api';
import { dataJson, tableCount, tableRows } from '@/utils/data';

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
}));
vi.mock('@/utils/data', () => ({
  tableCount: vi.fn(async () => 0),
  tableRows: vi.fn(async () => ({ rows: [] })),
  dataJson: vi.fn(async (/** @type {string} */ path) => (path === '/yara-rules'
    ? [{ name: 'a', enabled: true }, { name: 'b', enabled: false }]
    : [])),
}));

const asked = () => vi.mocked(apiJson).mock.calls.map(([path]) => path);
/** @param {string} name */
const section = (name) => screen.queryByRole('heading', { name, level: 2 }) ?? screen.queryByRole('heading', { name, level: 3 });

beforeEach(() => {
  me.held = [];
  me.system = [];
  me.hasProject = true;
  vi.mocked(apiJson).mockClear();
  vi.mocked(tableCount).mockClear();
  vi.mocked(tableRows).mockClear();
  vi.mocked(dataJson).mockClear();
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
    assert.equal(vi.mocked(tableCount).mock.calls.length + vi.mocked(tableRows).mock.calls.length + vi.mocked(dataJson).mock.calls.length, 0);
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
    await waitFor(() => assert.equal(vi.mocked(tableCount).mock.calls.length, 3));
    assert.deepEqual(vi.mocked(tableCount).mock.calls.map((c) => [c[0], c[1]]), [
      ['findings', { origin_name: { _eq: 'titus' } }],
      ['findings', { origin_name: { _eq: 'yara_scanner' } }],
      ['findings', undefined],
    ]);
    assert.equal(vi.mocked(dataJson).mock.calls.some(([path]) => path === '/yara-rules'), false);
  });

  it('counts the enabled Yara rules for who can see them, and a failed count leaves the rest', async () => {
    me.held = ['findings:List', 'files:View'];
    vi.mocked(tableCount).mockImplementation(async (_t, where) => {
      if (where) throw new Error('boom');
      return 42;
    });
    const quiet = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      render(<StatsOverview />);
      await screen.findByText('42');
      assert.ok(vi.mocked(dataJson).mock.calls.some(([path]) => path === '/yara-rules'));
      await screen.findByText('1');
    } finally {
      quiet.mockRestore();
      vi.mocked(tableCount).mockImplementation(async () => 0);
    }
  });

  it('asks for the files over time in buckets that start at the first interval', async () => {
    me.held = ['files:List'];
    // The first file arrived ten hours ago: hourly intervals
    const first = new Date(Date.now() - 10 * 60 * 60 * 1000).toISOString();
    vi.mocked(tableRows).mockResolvedValueOnce({ rows: [{ created_at: first }] });
    render(<StatsOverview />);
    await waitFor(() => assert.ok(vi.mocked(dataJson).mock.calls.some(([path]) => path.startsWith('/timeline/files?'))));
    const path = vi.mocked(dataJson).mock.calls.map(([p]) => p).find((p) => p.startsWith('/timeline/files?')) ?? '';
    const params = new URLSearchParams(path.split('?')[1]);
    assert.equal(params.get('bucket'), '1h');
    const start = new Date(params.get('start') ?? '');
    const end = new Date(params.get('end') ?? '');
    assert.equal(start.getMinutes(), 0);
    assert.equal(start.getSeconds(), 0);
    assert.equal((end.getTime() - start.getTime()) % (60 * 60 * 1000), 0);
    assert.ok(end.getTime() > Date.now());
    assert.deepEqual(vi.mocked(tableRows).mock.calls[0], ['files_enriched', {
      where: { originating_object_id: { _is_null: true } }, orderBy: [{ created_at: 'asc' }], limit: 1, columns: ['created_at'],
    }]);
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
