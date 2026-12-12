// @vitest-environment jsdom
// The Tools page: the deployment's switches, a boxed section per workspace.
import assert from 'node:assert/strict';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';

import ToolsTab from './ToolsTab';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => ({ reloadProjects: async () => {} }) }));

const WORKSPACES = [
  {
    name: 'file_triage', title: 'File Triage', tools: [
      { name: 'files', title: 'Files', description: 'Browse the files', sends_data_out: false, default_in_project: true, enabled: true },
      { name: 'assistants', title: 'AI assistants', description: 'Chat about the data', sends_data_out: true, default_in_project: false, enabled: false },
    ],
  },
  {
    name: 'outbound', title: 'External integrations', tools: [
      { name: 'alerts', title: 'Alert notifications', description: 'Send alerts', sends_data_out: true, default_in_project: true, enabled: true },
    ],
  },
];

afterEach(cleanup);

describe('ToolsTab', () => {
  it('shows a section per workspace, each tool with what it does, and switches one', async () => {
    /** @type {unknown[]} */
    const sent = [];
    vi.mocked(apiJson).mockImplementation(async (path, /** @type {any} */ options = {}) => {
      if (options.method) sent.push([path, options.method, options.body]);
      return WORKSPACES;
    });
    render(<ToolsTab />);
    const triage = await screen.findByRole('region', { name: 'File Triage' });
    within(triage).getByText('1 of 2 on');
    within(triage).getByText('Browse the files.');
    within(triage).getByText('Sends data outside Nemesis');
    within(triage).getByText('Starts off in new projects');
    // The switch here is the deployment's: no note that says so
    assert.equal(screen.queryByText('Off for the deployment'), null);
    const outbound = screen.getByRole('region', { name: 'External integrations' });
    within(outbound).getByText('1 of 1 on');
    assert.equal(within(outbound).queryByText('Starts off in new projects'), null);
    await userEvent.click(within(triage).getByRole('checkbox', { name: /AI assistants/ }));
    await waitFor(() => assert.deepEqual(sent, [['/api/tools/assistants', 'PUT', { enabled: true }]]));
  });
});
