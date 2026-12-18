import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { definitionOf, mayStart, mayStartNow, missingStartPermissions, startPermissions, startWaits } from './agentAccess.js';

/** @param {Record<string, unknown>} [definition] @param {Record<string, unknown>} [more] */
const view = (definition = {}, more = {}) => ({
  definition: {
    name: 'a', display_name: 'A', enabled: true, paused_reason: null, input_kind: 'object_id',
    run_permission: 'assistants:RunAnalysis', ...definition,
  },
  effective: { write_policy: {}, write_permissions: ['files:AddTransform', 'findings:Create'] },
  status: { enabled: true, paused_reason: null, global_pause: null, runnable: true, dispatch: null },
  spend: null, runs: null, problems: null,
  ...more,
});

/** @param {string[]} held */
const holding = (held) => (/** @type {string[]} */ ...names) => names.every((n) => held.includes(n));

describe('startPermissions', () => {
  it('is the run permission, the writes\' permissions and the one that opens the item', () => {
    assert.deepEqual(startPermissions(view()), ['assistants:RunAnalysis', 'files:AddTransform', 'findings:Create', 'files:View']);
    const triage = view({ input_kind: 'finding_id', run_permission: 'assistants:RunTriage' }, {
      effective: { write_policy: {}, write_permissions: ['findings:Triage'] },
    });
    assert.deepEqual(startPermissions(triage), ['assistants:RunTriage', 'findings:Triage', 'findings:View']);
  });

  it('needs no item permission for text input, and knows no writes of a definition that no longer passes', () => {
    assert.deepEqual(startPermissions(view({ input_kind: 'text' }, { effective: { write_policy: {}, write_permissions: [] } })), ['assistants:RunAnalysis']);
    assert.deepEqual(startPermissions(view({}, { effective: null })), ['assistants:RunAnalysis', 'files:View']);
  });
});

describe('mayStartNow', () => {
  const all = holding(['assistants:RunAnalysis', 'files:AddTransform', 'findings:Create', 'files:View']);

  it('holds with every permission, while the agent takes runs', () => {
    assert.equal(mayStartNow(view(), all), true);
    // The global pause only makes runs wait
    assert.equal(mayStartNow(view({}, { status: { enabled: true, paused_reason: null, global_pause: 'outage', runnable: false, dispatch: null } }), all), true);
  });

  it('fails for a missing permission, naming it', () => {
    const lacking = holding(['assistants:RunAnalysis', 'files:AddTransform', 'files:View']);
    assert.equal(mayStartNow(view(), lacking), false);
    assert.deepEqual(missingStartPermissions(view(), lacking), ['findings:Create']);
  });

  it('fails while disabled or paused, for an invalid definition, or an unknown agent', () => {
    assert.equal(mayStartNow(view({ enabled: false }), all), false);
    assert.equal(mayStartNow(view({}, { status: { enabled: true, paused_reason: 'budget spent', global_pause: null, runnable: false, dispatch: null } }), all), false);
    assert.equal(mayStartNow(view({}, { effective: null }), all), false);
    assert.equal(mayStartNow(definitionOf([view()], 'other'), all), false);
    assert.equal(mayStartNow(definitionOf(null, 'a'), all), false);
    assert.equal(mayStartNow(definitionOf([view()], 'a'), all), true);
  });
});

describe('mayStart and startWaits', () => {
  const all = () => true;
  const paused = { status: { enabled: true, paused_reason: 'budget spent', global_pause: null, runnable: false, dispatch: null } };

  it('permits a disabled or paused agent, saying why it waits', () => {
    assert.equal(mayStart(view({ enabled: false }), all), true);
    assert.equal(startWaits(view({ enabled: false })), 'A is disabled');
    assert.equal(mayStart(view({}, paused), all), true);
    assert.equal(startWaits(view({}, paused)), 'A is paused: budget spent');
    assert.equal(startWaits(view()), null);
    assert.equal(startWaits(undefined), null);
  });

  it('refuses a missing permission or an invalid definition', () => {
    assert.equal(mayStart(view(), holding(['assistants:RunAnalysis', 'files:View'])), false);
    assert.equal(mayStart(view({}, { effective: null }), all), false);
    assert.equal(mayStart(undefined, all), false);
  });
});
