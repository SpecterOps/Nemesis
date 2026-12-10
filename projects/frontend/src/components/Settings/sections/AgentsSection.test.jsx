// @vitest-environment jsdom
// The Agents settings: listed for those who run agents or manage the settings, prompts edited only by the latter,
// and the spend shown with system:Read.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch, apiJson } from '@/utils/api';
import AgentsSection from './AgentsSection';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn(), apiFetch: vi.fn() }));
const me = vi.hoisted(() => ({ project: /** @type {string[]} */ ([]), system: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    can: (/** @type {string[]} */ ...names) => names.every((n) => me.project.includes(n)),
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
  }),
}));

const AGENTS = { agents: [{ name: 'summarizer', type: 'llm_based', description: 'Summarizes text', enabled: true, has_prompt: true }] };

/** The paths requested. */
const requested = () => [
  ...vi.mocked(apiJson).mock.calls.map(([path]) => path),
  ...vi.mocked(apiFetch).mock.calls.map(([path]) => (typeof path === 'string' ? path : '')),
];

beforeEach(() => {
  me.project = [];
  me.system = [];
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiJson).mockImplementation(async (path) => (path === '/api/agents' ? AGENTS : {}));
  vi.mocked(apiFetch).mockReset();
  vi.mocked(apiFetch).mockImplementation(async () => Response.json({}));
});

describe('AgentsSection', () => {
  it('lists the agents to a settings manager, who may edit their prompts, without the spend', async () => {
    me.system = ['settings:Manage'];
    render(<AgentsSection />);
    await screen.findByText('Summarizes text');
    screen.getByRole('button', { name: /Edit/ });
    assert.equal(requested().some((path) => path.includes('spend')), false);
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
