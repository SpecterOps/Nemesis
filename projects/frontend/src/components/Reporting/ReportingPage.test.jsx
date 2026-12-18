// @vitest-environment jsdom
// The sources list: every source, most recently active first, each linking to its report.
import assert from 'node:assert/strict';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';

import ReportingPage from './ReportingPage';

vi.mock('@/utils/api', () => ({ apiJson: vi.fn() }));

/** @param {string} name @param {string | null} lastActivity @param {number} [verified] @param {number} [files] */
const source = (name, lastActivity, verified = 0, files = 1200) => ({
  source: name, file_count: files, finding_count: 3, verified_findings: verified, last_activity: lastActivity,
});

describe('the sources list', () => {
  it('lists the sources most recently active first, each linking to its report', async () => {
    vi.mocked(apiJson).mockResolvedValue({
      summary: { total_sources: 3, total_files: 3600, total_findings: 9, verified_true_positives: 2 },
      sources: [
        source('host://old', '2026-01-01T00:00:00Z'),
        source('host://new', '2026-12-01T08:30:00Z', 2),
        source('host://never', null),
      ],
    });
    render(<MemoryRouter><ReportingPage /></MemoryRouter>);
    const table = within(await screen.findByRole('region', { name: 'Sources' }));
    const links = table.getAllByRole('link');
    assert.deepEqual(links.map((a) => a.textContent), ['host://new', 'host://old', 'host://never']);
    assert.equal(links[0].getAttribute('href'), `/reporting/source/${encodeURIComponent('host://new')}`);
    table.getByText('2026-12-01 08:30:00');
    assert.equal(table.getAllByText('1,200').length, 3);
    // The default order is nothing to reset
    assert.equal(screen.queryByRole('button', { name: 'Reset sort & filters' }), null);
  });

  it('sorts each column by its kind: dates in time order, counts as numbers, names naturally, empty last', async () => {
    vi.mocked(apiJson).mockResolvedValue({
      summary: { total_sources: 4, total_files: 0, total_findings: 0, verified_true_positives: 0 },
      sources: [
        source('host10', '2026-02-03T09:00:00Z', 0, 9),
        source('host2', '2025-11-30T23:59:59Z', 0, 100),
        source('Host1', '2026-02-03T10:00:00Z', 0, 25),
        source('host3', null, 0, 1000),
      ],
    });
    const user = userEvent.setup();
    render(<MemoryRouter><ReportingPage /></MemoryRouter>);
    const table = within(await screen.findByRole('region', { name: 'Sources' }));
    const order = () => table.getAllByRole('link').map((a) => a.textContent);
    // Default: newest activity first (a later hour the same day, then an earlier month), never-active last
    assert.deepEqual(order(), ['Host1', 'host10', 'host2', 'host3']);
    await user.click(table.getByRole('button', { name: 'Last Activity (UTC)' }));
    assert.deepEqual(order(), ['host2', 'host10', 'Host1', 'host3']);
    // Counts as numbers (9 < 25 < 100 < 1000), not as text
    await user.click(table.getByRole('button', { name: 'Files' }));
    assert.deepEqual(order(), ['host10', 'Host1', 'host2', 'host3']);
    await user.click(table.getByRole('button', { name: 'Files' }));
    assert.deepEqual(order(), ['host3', 'host2', 'Host1', 'host10']);
    // Names naturally (host2 before host10), ignoring case
    await user.click(table.getByRole('button', { name: 'Source' }));
    assert.deepEqual(order(), ['Host1', 'host2', 'host3', 'host10']);
  });
});
