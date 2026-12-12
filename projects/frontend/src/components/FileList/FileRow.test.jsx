// @vitest-environment jsdom
// A file's findings count: a dash where the server hides it (null), never "null" or NaN.
import { render, screen } from '@testing-library/react';
import { describe, it } from 'vitest';

import { FileRow } from './FileList';

/** @param {number | null} count */
const renderRow = (count) => render(
  <FileRow
    file={{ object_id: 'o1', path: '/C:/notes.txt', agent_id: 'a', source: 's', size: 10, timestamp: '2026-01-01T00:00:00Z', magic_type: 'ASCII text', findings_count: count, files_view_histories: [] }}
    index={0} isTriageMode={false} isSelected={false} isChecked={false} onRowClick={() => {}} username="u" showFindings
  />,
);

describe('a file row', () => {
  it('shows the findings count', () => {
    renderRow(3);
    screen.getByText('3');
  });

  it('shows a dash for a count the user may not see', () => {
    const { container } = renderRow(null);
    screen.getByText('–');
    if (/null|NaN/.test(container.textContent ?? '')) throw new Error(container.textContent ?? '');
  });
});
