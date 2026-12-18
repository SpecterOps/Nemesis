// @vitest-environment jsdom
// The AI risk assessment is offered while the AI assistants are known to be on: disabled, saying where to switch them
// on, while they are off, and hidden when the project's tools can't be read.
import assert from 'node:assert/strict';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch, apiJson } from '@/utils/api';
import SystemReportPage from './SystemReportPage';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn(), apiFetch: vi.fn() }));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [{ llm: true, monitoring: false }, true] }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ projectId: 'id-alpha', can: (/** @type {string[]} */ ...names) => names.every((n) => n === 'reports:Generate') }),
}));
// Charts need a laid-out page, which jsdom doesn't have
vi.mock('recharts', async (importOriginal) => ({
  ...(await importOriginal()),
  ResponsiveContainer: () => null,
}));

const REPORT = {
  summary: { total_sources: 1, total_files: 2, total_findings: 3, verified_true_positives: 0 },
  sources: [], findings_by_category: {}, findings_by_severity: {},
};

/** @param {boolean} enabled @param {boolean} [enabledGlobally] */
const assistants = (enabled, enabledGlobally = true) => [
  { name: 'files', title: 'Files', workspace: 'file_triage', enabled: true, enabled_globally: true, sends_data_out: false },
  { name: 'assistants', title: 'AI assistants', workspace: 'file_triage', enabled, enabled_globally: enabledGlobally, sends_data_out: true },
];

/** @param {unknown} tools what GET /projects/id-alpha/tools answers; an Error is thrown */
const serve = (tools) => {
  vi.mocked(apiJson).mockImplementation(async (path) => {
    if (path === '/api/reports/system') return REPORT;
    if (path === '/api/projects/id-alpha/tools') {
      if (tools instanceof Error) throw tools;
      return tools;
    }
    throw new Error(`unexpected ${path}`);
  });
};

const renderPage = () => render(<MemoryRouter><SystemReportPage /></MemoryRouter>);
const button = () => /** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: /Generate AI Risk Assessment/ }));
const noButton = () => assert.equal(screen.queryByRole('button', { name: /Generate AI Risk Assessment/ }), null);
const toolsRead = () => waitFor(() => assert.ok(vi.mocked(apiJson).mock.calls.some(([p]) => p === '/api/projects/id-alpha/tools')));

beforeEach(() => {
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiFetch).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('the AI risk assessment', () => {
  it('can be asked for while the AI assistants are on', async () => {
    serve(assistants(true));
    renderPage();
    await screen.findByText('System-Wide Report');
    await screen.findByRole('button', { name: /Generate AI Risk Assessment/ });
    assert.equal(button().disabled, false);
  });

  it('is disabled, saying where to switch them on, while they are off in the project', async () => {
    serve(assistants(false));
    renderPage();
    const reason = await screen.findByText(/switched off for this project\. They are switched on in the project's Tools tab/);
    assert.equal(button().disabled, true);
    assert.equal(button().title, reason.textContent);
    assert.equal(button().getAttribute('aria-describedby'), reason.id);
  });

  it('is disabled while they are off for the whole deployment', async () => {
    serve(assistants(true, false));
    renderPage();
    const reason = await screen.findByText(/switched off for the whole deployment\. They are switched on in Settings › Tools/);
    assert.equal(button().disabled, true);
    assert.equal(button().title, reason.textContent);
  });

  it("is hidden when the project's tools can't be read", async () => {
    serve(new Error('forbidden'));
    renderPage();
    await screen.findByText('System-Wide Report');
    await toolsRead();
    noButton();
  });

  it("explains the server's refusal when they were switched off after the page loaded", async () => {
    serve(assistants(true));
    renderPage();
    await screen.findByRole('button', { name: /Generate AI Risk Assessment/ });
    vi.mocked(apiJson).mockRejectedValueOnce(Object.assign(new Error('AI assistants are switched off for this project or for the whole deployment.'), { status: 409, code: 'assistants_off' }));
    await userEvent.click(button());
    await screen.findByText('AI assistants are switched off for this project or for the whole deployment.');
    assert.equal(screen.queryByText(/AI risk assessment failed/), null);
  });
});
