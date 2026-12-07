import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { transformDisplayType } from './transformDisplay.js';

describe('transformDisplayType', () => {
  it("uses the transform's declared display type", () => {
    for (const type of ['monaco', 'pdf', 'markdown', 'image', 'csv']) {
      assert.equal(transformDisplayType({ type: 'x', metadata: { display_type_in_dashboard: type } }), type);
    }
  });

  it('shows a csv transform that declares no display type as a table', () => {
    assert.equal(transformDisplayType({ type: 'csv', metadata: {} }), 'csv');
    assert.equal(transformDisplayType({ type: 'csv', metadata: null }), 'csv');
    assert.equal(transformDisplayType({ type: 'csv' }), 'csv');
  });

  it('gives other transforms without a known display type no tab', () => {
    assert.equal(transformDisplayType({ type: 'extracted_text', metadata: {} }), null);
    assert.equal(transformDisplayType({ type: 'x', metadata: { display_type_in_dashboard: 'video' } }), null);
  });
});
