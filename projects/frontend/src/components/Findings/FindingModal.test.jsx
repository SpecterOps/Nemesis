// @vitest-environment jsdom
// A finding's details: its file linked, and → offered, only to who may look at files.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, it } from 'vitest';

import FindingModal from './FindingModal';

const FINDING = { object_id: 'o1', finding_id: 1, finding_name: 'aws_key', category: 'credential', data: [], files_enriched: { path: '/C:/keys.txt' } };

/** @param {boolean} canOpenFile */
const renderModal = (canOpenFile) => render(
  <MemoryRouter><FindingModal isOpen onClose={() => {}} finding={FINDING} canOpenFile={canOpenFile} /></MemoryRouter>,
);

describe('FindingModal', () => {
  it('links the file with files:View', () => {
    renderModal(true);
    screen.getByText('Press → to view the file, ← or Esc to go back.');
    screen.getByRole('button', { name: '/C:/keys.txt' });
  });

  it('neither links nor offers the file without it', () => {
    renderModal(false);
    screen.getByText('Press ← or Esc to go back.');
    assert.equal(screen.queryByText('/C:/keys.txt'), null);
    assert.equal(screen.queryByText(/view the file/), null);
  });
});
