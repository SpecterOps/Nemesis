// The Files list's URL state: the findings filter and sort only for those who can list findings.
import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { readFilesUrlState } from './fileQuery.js';

describe('readFilesUrlState', () => {
  const url = new URLSearchParams('findings=true&sort_column=findings&sort_direction=asc');

  it('keeps the findings filter and sort with findings:List', () => {
    const state = readFilesUrlState(url, true);
    assert.equal(state.filters.onlyWithFindings, true);
    assert.equal(state.sortColumn, 'findings');
    assert.equal(state.sortDirection, 'asc');
  });

  it('ignores them without it: the counts are hidden, so they would hide every file', () => {
    const state = readFilesUrlState(url, false);
    assert.equal(state.filters.onlyWithFindings, false);
    assert.equal(state.sortColumn, 'timestamp');
  });
});
