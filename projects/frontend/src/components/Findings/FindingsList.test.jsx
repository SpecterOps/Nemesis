// @vitest-environment jsdom
// Triage mode is for triaging: without findings:Triage the page neither advertises it nor enters it.
import assert from 'node:assert/strict';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { TriageModeProvider } from '@/contexts/TriageModeContext';
import FindingsList from './FindingsList';

const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ username: 'analyst', can: (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n)) }),
}));
const FINDING = {
  finding_id: 7, finding_name: 'aws_key', category: 'credential', severity: 8, origin_type: 'enrichment', origin_name: 'titus',
  created_at: '2026-01-01T00:00:00Z', object_id: 'o1', files_enriched: null, finding_triage_histories: [],
};
vi.mock('@/hooks/pagedList', async (importOriginal) => ({
  ...(await importOriginal()),
  fetchPage: vi.fn(async () => ({ rows: [FINDING], total: 1 })),
}));
vi.mock('@/utils/data', () => ({
  dataJson: vi.fn(async () => ({})),
  tableRows: vi.fn(async () => ({ rows: [] })),
}));
vi.mock('@/utils/changes', () => ({ onChangesOf: () => () => {}, subscribeToChanges: () => () => {} }));

const renderList = () => render(<MemoryRouter initialEntries={['/findings']}><TriageModeProvider><FindingsList /></TriageModeProvider></MemoryRouter>);

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('triage mode', () => {
  it("is offered with findings:Triage, and 't' enters it", async () => {
    me.held = ['findings:List', 'findings:Triage'];
    renderList();
    await screen.findByText('aws_key');
    screen.getByText("Press 't' to enter triage mode");
    fireEvent.keyDown(window, { key: 't' });
    await screen.findByText(/Triage Mode Active/);
  });

  it("is neither offered nor entered without it", async () => {
    me.held = ['findings:List'];
    renderList();
    await screen.findByText('aws_key');
    assert.equal(screen.queryByText(/enter triage mode/), null);
    fireEvent.keyDown(window, { key: 't' });
    assert.equal(screen.queryByText(/Triage Mode Active/), null);
  });
});
