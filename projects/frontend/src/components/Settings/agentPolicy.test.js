// The client-side copy of the effective write policy against cases from libs/common/tests/test_agent_policy.py (and
// the definitions' own checks): the same inputs must give the same policies.
import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import {
  allowedTools, effectiveForDraft, effectiveLabel, effectiveWritePolicy, handlerTools, MCP_SERVERS, receivesUntrustedContent,
  toolKind, writeTools,
} from './agentPolicy.js';

const W = ['triage_finding', 'create_finding', 'tag_file', 'add_transform'];
/** @param {string[]} names @returns {[string, string][]} */
const nemesis = (names) => names.map((n) => ['nemesis', n]);
/** @param {string[]} tools @param {string | null} builder @param {Record<string, unknown>} [more] */
const policy = (tools, builder = 'none', more = {}) =>
  effectiveWritePolicy({
    tools: nemesis(tools), writePolicy: Object.fromEntries(W.map((t) => [t, 'auto'])), inputBuilder: builder,
    allowAutoAfterUntrustedRead: false, ...more,
  });

describe('effectiveWritePolicy parity with agent_policy.effective_write_policy', () => {
  it('keeps auto when no file-derived content arrives', () => {
    assert.deepEqual(policy(['search_files', ...W]), { add_transform: 'auto', create_finding: 'auto', tag_file: 'auto', triage_finding: 'auto' });
  });

  for (const [tools, builder] of /** @type {[string[], string | null][]} */ ([
    [['read_file'], 'none'], [['search_content'], 'none'], [['get_finding'], 'none'],
    [['search_files'], 'file_text'], [['search_files'], 'finding_summary'], [['search_files'], 'some_builtin_builder'],
    [['search_files'], null],
  ])) {
    it(`turns auto into approve except the additive writes (${tools.join(', ')}, builder ${String(builder)})`, () => {
      assert.deepEqual(policy([...tools, ...W], builder), { add_transform: 'auto', create_finding: 'approve', tag_file: 'auto', triage_finding: 'approve' });
    });
  }

  it('keeps auto under the override', () => {
    assert.deepEqual(policy(['read_file', ...W], 'file_text', { allowAutoAfterUntrustedRead: true }), { add_transform: 'auto', create_finding: 'auto', tag_file: 'auto', triage_finding: 'auto' });
  });

  it('never loosens a policy', () => {
    const found = policy(['tag_file', 'triage_finding', 'create_finding'], 'file_text', {
      allowAutoAfterUntrustedRead: true, writePolicy: { tag_file: 'approve', triage_finding: 'deny', create_finding: 'approve' },
    });
    assert.deepEqual(found, { create_finding: 'approve', tag_file: 'approve', triage_finding: 'deny' });
  });

  it('denies a write without a policy or with an unknown one, or when the policy is not an object', () => {
    const three = ['tag_file', 'triage_finding', 'create_finding'];
    assert.deepEqual(policy(three, 'none', { writePolicy: { tag_file: 'sometimes' } }), { create_finding: 'deny', tag_file: 'deny', triage_finding: 'deny' });
    assert.deepEqual(policy(['tag_file'], 'none', { writePolicy: null }), { tag_file: 'deny' });
    assert.deepEqual(policy(['tag_file'], 'none', { writePolicy: 'auto' }), { tag_file: 'deny' });
  });

  it('counts run_agent as a write that returns content', () => {
    assert.equal(toolKind('nemesis', 'run_agent'), 'W');
    assert.deepEqual(policy(['run_agent'], 'none', { writePolicy: { run_agent: 'auto' } }), { run_agent: 'approve' });
  });

  it('ignores reads, unknown tools and unknown servers', () => {
    assert.deepEqual(effectiveWritePolicy({ tools: [['nemesis', 'read_file'], ['nemesis', 'nope'], ['other', 'tag_file']], writePolicy: { tag_file: 'auto' }, inputBuilder: 'none', allowAutoAfterUntrustedRead: false }), {});
  });
});

describe('receivesUntrustedContent', () => {
  it('follows the content tools and the input builder', () => {
    assert.equal(receivesUntrustedContent({ inputBuilder: 'none', tools: nemesis(['search_files']) }), false);
    assert.equal(receivesUntrustedContent({ inputBuilder: 'none', tools: nemesis(['read_file']) }), true);
    assert.equal(receivesUntrustedContent({ inputBuilder: 'file_text', tools: [] }), true);
  });
});

describe('a draft', () => {
  it('takes its output handler tools into its effective policy, with the definition as written', () => {
    const draft = { toolsets: [], input_builder: 'file_text', output_handler: 'findings', write_policy: { create_finding: 'auto' } };
    assert.deepEqual(effectiveForDraft(draft), { create_finding: 'approve' });
    assert.deepEqual(effectiveForDraft({ ...draft, allow_auto_after_untrusted_read: true }), { create_finding: 'auto' });
    assert.deepEqual(effectiveForDraft({ ...draft, allow_auto_after_untrusted_read: 'yes' }), { create_finding: 'approve' });
  });

  it('defaults a left-out input builder to none, as the model does', () => {
    assert.deepEqual(effectiveForDraft({ toolsets: [{ server: 'nemesis', tools: ['create_finding'] }], write_policy: { create_finding: 'auto' } }), { create_finding: 'auto' });
  });

  it('lists the write tools of the toolsets and the handler once each', () => {
    const rows = writeTools({ toolsets: [{ server: 'nemesis', tools: ['add_transform', 'read_file'] }], output_handler: 'credential_analysis' });
    assert.deepEqual(rows, [
      { tool: 'add_transform', viaToolset: true, viaHandler: true },
      { tool: 'create_finding', viaToolset: false, viaHandler: true },
    ]);
  });

  it('copies the catalog shapes', () => {
    assert.deepEqual(handlerTools('nope'), []);
    assert.deepEqual(handlerTools(3), []);
    assert.deepEqual(allowedTools('x'), []);
    assert.deepEqual(allowedTools([{ server: 'nemesis', tools: ['a', 'a', 5] }, 7]), [['nemesis', 'a']]);
    assert.equal(Object.keys(MCP_SERVERS.nemesis).length, 20);
  });
});

describe('effectiveLabel', () => {
  it('shows what the rule changed', () => {
    assert.equal(effectiveLabel('approve', 'approve'), 'approve');
    assert.equal(effectiveLabel('auto', 'approve'), 'auto → approve (reads file content)');
    assert.equal(effectiveLabel(undefined, 'deny'), 'no policy → deny');
    assert.equal(effectiveLabel('maybe', 'deny'), 'maybe → deny');
  });
});
