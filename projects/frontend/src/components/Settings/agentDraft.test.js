import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { draftProblems, hookOptions, reconcilePolicy, sortProblems, toggleTool, TRIGGER_TYPES, unknownPlaceholders } from './agentDraft.js';

describe('placeholders', () => {
  it('finds the ones the input kind does not fill', () => {
    assert.deepEqual(unknownPlaceholders('Read {content} of {file_name}, {nope}', 'object_id'), ['nope']);
    assert.deepEqual(unknownPlaceholders('{content}', 'finding_id'), ['content']);
    assert.deepEqual(unknownPlaceholders('no placeholders', 'text'), []);
  });
});

describe('triggers', () => {
  it('never offers action_decided', () => {
    assert.deepEqual(TRIGGER_TYPES, ['manual', 'finding', 'file']);
  });

  it('refuses a file trigger without a filter, a service account, or the object_id input kind', () => {
    const file = { type: 'file', mime_types: [], extensions: [], tags: [] };
    const messages = draftProblems({ input_kind: 'finding_id', triggers: [file] }).map((p) => p.message).join('\n');
    assert.match(messages, /at least one of mime types, extensions or tags/);
    assert.match(messages, /needs a service account/);
    assert.match(messages, /input kind must be object_id/);
    assert.deepEqual(draftProblems({ input_kind: 'object_id', service_account: 'svc', triggers: [{ ...file, tags: ['x'] }] }), []);
  });

  it('wants a service account for a finding trigger and none for a manual one', () => {
    assert.equal(draftProblems({ input_kind: 'finding_id', triggers: [{ type: 'finding' }] }).length, 1);
    assert.deepEqual(draftProblems({ input_kind: 'finding_id', triggers: [{ type: 'manual' }] }), []);
  });
});

describe('the write policy follows the tools', () => {
  it('adds approve for a new write tool and handler tool, and drops what nothing needs', () => {
    const next = reconcilePolicy({ toolsets: [{ server: 'nemesis', tools: ['tag_file'] }], output_handler: 'findings', write_policy: { tag_file: 'auto', add_transform: 'auto' } });
    assert.deepEqual(next.write_policy, { create_finding: 'approve', tag_file: 'auto' });
  });

  it('toggles a tool and drops a server left empty', () => {
    const one = toggleTool([], 'nemesis', 'tag_file', true);
    assert.deepEqual(one, [{ server: 'nemesis', tools: ['tag_file'] }]);
    assert.deepEqual(toggleTool(one, 'nemesis', 'tag_file', false), []);
  });
});

describe('hookOptions', () => {
  it('offers the generic hooks, all for a built-in agent, and keeps the current one', () => {
    assert.deepEqual(hookOptions(['a'], ['b'], false, 'a'), ['a']);
    assert.deepEqual(hookOptions(['a'], ['b'], true, 'a'), ['a', 'b']);
    assert.deepEqual(hookOptions(['a'], ['b'], false, 'b'), ['a', 'b']);
  });
});

describe('sortProblems', () => {
  it('puts a problem under the field it names and the rest at the top', () => {
    const { byField, general } = sortProblems([
      'limits.max_requests: must be positive', 'prompt_template uses {nope}', 'a file trigger needs a service_account to act as',
      "write tool 'tag_file' has no write_policy (auto, approve or deny)", 'something else entirely',
    ]);
    assert.deepEqual(Object.keys(byField).sort(), ['limits', 'prompt_template', 'service_account', 'write_policy']);
    assert.deepEqual(general, ['something else entirely']);
  });
});
