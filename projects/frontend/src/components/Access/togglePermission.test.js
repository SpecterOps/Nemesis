import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { togglePermission } from './togglePermission.js';

const CATALOG = [
  { name: 'files:Read', requires: [] },
  { name: 'projects:AccessAll', requires: [] },
  { name: 'chatbot:Use', requires: ['projects:AccessAll'] },
  { name: 'reports:Read', requires: ['files:Read', 'projects:AccessAll'] },
];

describe('togglePermission', () => {
  it('adds what a permission requires', () => {
    assert.deepEqual(togglePermission([], 'chatbot:Use', CATALOG), ['projects:AccessAll', 'chatbot:Use']);
    assert.deepEqual(togglePermission(['chatbot:Use', 'projects:AccessAll'], 'reports:Read', CATALOG), [
      'files:Read',
      'projects:AccessAll',
      'chatbot:Use',
      'reports:Read',
    ]);
  });

  it('removes what required a removed permission', () => {
    const all = CATALOG.map((p) => p.name);
    assert.deepEqual(togglePermission(all, 'projects:AccessAll', CATALOG), ['files:Read']);
    assert.deepEqual(togglePermission(all, 'chatbot:Use', CATALOG), ['files:Read', 'projects:AccessAll', 'reports:Read']);
  });

  it('keeps unrelated permissions and catalog order', () => {
    assert.deepEqual(togglePermission(['projects:AccessAll'], 'files:Read', CATALOG), ['files:Read', 'projects:AccessAll']);
  });
});
