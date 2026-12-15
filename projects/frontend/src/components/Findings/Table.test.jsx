// @vitest-environment jsdom
// A finding's row offers the triage buttons only to those who may triage; others see the triage it has.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, it, vi } from 'vitest';

import TableRow from './Table';

const finding = {
  finding_id: 7, finding_name: 'aws_key', category: 'credential', severity: 8, origin_name: 'titus', created_at: '2026-01-01T00:00:00Z',
  object_id: 'o1', files_enriched: null, finding_triage_histories: [{ value: 'true_positive', automated: false, explanation: null, confidence: null }],
};

/**
 * @param {((findingId: number, value: string) => void) | null} onTriage @param {boolean} [canOpenFile]
 * @param {typeof finding.finding_triage_histories} [triages]
 */
const renderRow = (onTriage, canOpenFile = true, triages = finding.finding_triage_histories) => render(
  <MemoryRouter>
    <TableRow
      finding={{ ...finding, finding_triage_histories: triages }} index={0} height={40} isTriageMode={false} isSelected={false} isChecked={false}
      onRowClick={() => {}} onTriage={onTriage} canOpenFile={canOpenFile}
    />
  </MemoryRouter>,
);

describe('a finding row', () => {
  it('triages with findings:Triage', async () => {
    const onTriage = vi.fn();
    renderRow(onTriage);
    await userEvent.click(screen.getByRole('button', { name: 'Mark as false positive' }));
    assert.deepEqual(onTriage.mock.calls, [[7, 'false_positive']]);
  });

  it('offers no triage without it, and the row still shows (no file to name: the files are not visible)', () => {
    renderRow(null);
    assert.equal(screen.queryByRole('button', { name: /Mark as/ }), null);
    screen.getAllByText('Unknown path');
  });

  it('shows only the current triage, named, without findings:Triage', () => {
    renderRow(null);
    assert.deepEqual(screen.getAllByRole('img').map((i) => i.getAttribute('aria-label')), ['True positive']);
  });

  it('shows no triage icons for an untriaged finding without findings:Triage', () => {
    const { container } = renderRow(null, true, []);
    assert.equal(screen.queryAllByRole('img').length, 0);
    assert.equal(container.querySelectorAll('svg').length, 0);
  });

  it('links no file without files:List', () => {
    renderRow(null, false);
    assert.equal(screen.queryByRole('button', { name: /path/ }), null);
    assert.equal(screen.queryByText('Unknown path'), null);
    screen.getByText('–');
  });
});
