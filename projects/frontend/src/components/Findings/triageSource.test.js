// Who wrote a triage entry, and the findings queries and filters that read it.
import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import {
  buildFindingsWhere, FINDING_ROW_FIELDS, matchesAfterHumanTriage, triageSourceCondition, triageStateCondition, TRIAGE_SOURCES,
} from './findingsQuery.js';
import { mcpActionHref, TRIAGE_ENTRY_FIELDS, triageActionId, triageSource } from './triageSource.js';

describe('triageSource', () => {
  it('is mcp for an entry with an action id (automated, as MCP entries are)', () => {
    assert.equal(triageSource({ automated: true, action_id: 3 }), 'mcp');
    assert.equal(triageActionId({ automated: true, action_id: 3 }), 3);
  });

  it("is automated for the built-in agent's entry: automated, no action id", () => {
    assert.equal(triageSource({ automated: true, action_id: null }), 'automated');
    assert.equal(triageSource({ automated: true }), 'automated');
  });

  it("is human for a person's entry, and none for no entry", () => {
    assert.equal(triageSource({ automated: false, action_id: null }), 'human');
    assert.equal(triageSource(null), 'none');
    assert.equal(triageSource(undefined), 'none');
  });

  it('ignores an action id that is not a positive integer', () => {
    for (const bad of [0, -1, 1.5, '3', Number.NaN, Number.MAX_SAFE_INTEGER + 2, {}]) {
      assert.equal(triageActionId({ automated: true, action_id: bad }), null, JSON.stringify(bad));
      assert.equal(triageSource({ automated: true, action_id: bad }), 'automated');
    }
  });

  it('links to the MCP Actions page showing that one action', () => {
    assert.equal(mcpActionHref(3), '/mcp-actions?id=3');
  });
});

describe('the findings queries read action_id', () => {
  it('asks for the latest triage entry with its action_id', () => {
    assert.ok(TRIAGE_ENTRY_FIELDS.split(/\s+/).includes('action_id'));
    const history = FINDING_ROW_FIELDS.match(/finding_triage_histories\([^)]*\)\s*\{([^}]*)\}/);
    assert.ok(history, FINDING_ROW_FIELDS);
    assert.ok(history[1].split(/\s+/).includes('action_id'), history[1]);
    for (const field of ['automated', 'username', 'value', 'explanation']) assert.ok(history[1].includes(field));
  });
});

describe('the triage source filter', () => {
  it("offers MCP next to the existing sources, whose conditions don't change", () => {
    assert.deepEqual(TRIAGE_SOURCES, ['all', 'automated', 'mcp', 'human']);
    assert.deepEqual(triageSourceCondition('automated'), { triage_automated: { _eq: true } });
    assert.deepEqual(triageSourceCondition('human'), {
      _and: [{ triage_id: { _is_null: false } }, { triage_automated: { _eq: false } }],
    });
    assert.equal(triageSourceCondition('all'), null);
  });

  it("finds MCP triage through the finding's latest entry (findings.triage_id)", () => {
    assert.deepEqual(triageSourceCondition('mcp'), { findings_triage_history: { action_id: { _is_null: false } } });
    assert.deepEqual(buildFindingsWhere({ triageState: 'all', triageSource: 'mcp' }), {
      findings_triage_history: { action_id: { _is_null: false } },
    });
  });

  it('keeps the default view: an automated false_positive (MCP or built-in) hides a finding', () => {
    // The default "Untriaged + Actionable" view is untriaged, or an automated true_positive / needs_review
    assert.deepEqual(triageStateCondition('untriaged_and_actionable'), {
      _or: [
        { triage_id: { _is_null: true } },
        { _and: [{ triage_automated: { _eq: true } }, { triage_value: { _in: ['true_positive', 'needs_review'] } }] },
      ],
    });
  });

  it('drops a row from the MCP view once a person triages it', () => {
    assert.equal(matchesAfterHumanTriage('true_positive', 'all', 'mcp'), false);
    assert.equal(matchesAfterHumanTriage('true_positive', 'all', 'human'), true);
  });
});
