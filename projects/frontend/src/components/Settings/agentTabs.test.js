import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { FORM_FIELDS } from './agentDraft.js';
import { FIELD_TAB, TABS, tabsWithProblems } from './agentTabs.js';

describe('the tabs', () => {
  it('put every field the form shows a problem under on a tab that exists', () => {
    const ids = TABS.map((t) => t.id);
    for (const field of FORM_FIELDS) assert.ok(ids.includes(FIELD_TAB[/** @type {keyof typeof FIELD_TAB} */ (field)]), field);
  });

  it('mark the tabs of the form problems, the blockers and the fields the service named', () => {
    assert.deepEqual([...tabsWithProblems({ input_kind: 'object_id' }, [], [])], []);
    const file = { input_kind: 'object_id', triggers: [{ type: 'file' }] };
    assert.deepEqual([...tabsWithProblems(file, [], [])], ['triggers']);
    assert.deepEqual([...tabsWithProblems({}, ['output_schema'], ['limits', 'prompt_template', 'unknown_field'])].sort(), ['basics', 'limits', 'prompt']);
  });
});
