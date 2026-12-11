// @vitest-environment jsdom
// The Agents settings: listed for those who run agents or manage the settings, prompts edited only by the latter,
// and the spend shown with system:Read.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import AgentsSection from './AgentsSection';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const me = vi.hoisted(() => ({ project: /** @type {string[]} */ ([]), system: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    can: (/** @type {string[]} */ ...names) => names.every((n) => me.project.includes(n)),
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
  }),
}));

const AGENTS = { agents: [{ name: 'summarizer', type: 'llm_based', description: 'Summarizes text', enabled: true, has_prompt: true }] };

/** The paths requested. */
const requested = () => vi.mocked(apiJson).mock.calls.map(([path]) => path);

beforeEach(() => {
  me.project = [];
  me.system = [];
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiJson).mockImplementation(async (path) => {
    if (path === '/api/agents') return AGENTS;
    if (path === '/api/data/agent-prompts/summarizer') return { name: 'summarizer', prompt: 'Old prompt' };
    return {};
  });
});

describe('AgentsSection', () => {
  it('lists the agents to a settings manager, who may edit their prompts, without the spend', async () => {
    me.system = ['settings:Manage'];
    render(<AgentsSection />);
    await screen.findByText('Summarizes text');
    screen.getByRole('button', { name: /Edit/ });
    assert.equal(requested().some((path) => path.includes('spend')), false);
  });

  it("loads an agent's prompt for editing and saves the new one", async () => {
    me.system = ['settings:Manage'];
    render(<AgentsSection />);
    fireEvent.click(await screen.findByRole('button', { name: /Edit/ }));
    const box = /** @type {HTMLTextAreaElement} */ (await screen.findByDisplayValue('Old prompt'));
    fireEvent.change(box, { target: { value: 'New prompt' } });
    fireEvent.click(screen.getByRole('button', { name: /Save/ }));
    await waitFor(() => assert.ok(vi.mocked(apiJson).mock.calls.some(([path, options]) =>
      path === '/api/data/agent-prompts/summarizer' && options?.method === 'PUT'
      && JSON.stringify(options.body) === JSON.stringify({ prompt: 'New prompt', description: 'Summarizes text' }))));
  });

  it('lists the agents read only to someone who runs them', async () => {
    me.project = ['assistants:RunAnalysis'];
    render(<AgentsSection />);
    await screen.findByText('Summarizes text');
    assert.equal(screen.queryByRole('button', { name: /Edit/ }), null);
  });

  it('asks for no agents without either permission, and says why', async () => {
    me.system = ['system:Read'];
    render(<AgentsSection />);
    await screen.findByText(/The agents are listed for those who can run them/);
    assert.equal(requested().includes('/api/agents'), false);
  });
});
