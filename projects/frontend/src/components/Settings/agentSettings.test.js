import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { editorText, failureText, NEW_AGENT_TEXT, parseEditorText, pauseBanner, saveDefinition, spendText } from './agentSettings.js';

/** @param {unknown} body @param {number} [status] */
const respond = (body, status = 200) => async () =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('pauseBanner', () => {
  const switchOff = { paused: false, reason: null, updated_by: null, updated_at: null };

  it('has no banner while the agents run', () => {
    assert.equal(pauseBanner(null), null);
    assert.equal(pauseBanner({ paused: false, reason: null, setting: false, switch: switchOff }), null);
  });

  it('says the switch paused them, who, why, and that turning it off lets them run', () => {
    const banner = pauseBanner({
      paused: true, reason: 'x', setting: false,
      switch: { paused: true, reason: 'LiteLLM is down', updated_by: 'alice', updated_at: '2026-12-08T10:00:00Z' },
    });
    assert.equal(banner?.title, 'All agents are paused by the pause switch');
    const text = banner?.lines.join(' ') ?? '';
    assert.match(text, /by alice/);
    assert.match(text, /LiteLLM is down/);
    assert.match(text, /Turn it off to let the agents run again/);
    assert.doesNotMatch(text, /AGENTS_PAUSED/);
  });

  it("says the AGENTS_PAUSED setting paused them and that the switch can't lift it", () => {
    const banner = pauseBanner({ paused: true, reason: 'x', setting: true, switch: switchOff });
    assert.equal(banner?.title, 'All agents are paused by the AGENTS_PAUSED setting');
    assert.match(banner?.lines.join(' ') ?? '', /switch can't lift it/);
  });

  it('names both sources when both pause them', () => {
    const banner = pauseBanner({
      paused: true, reason: 'x', setting: true,
      switch: { paused: true, reason: null, updated_by: 'bob', updated_at: null },
    });
    assert.match(banner?.title ?? '', /AGENTS_PAUSED setting and by the pause switch/);
    assert.match(banner?.lines.join(' ') ?? '', /Turning the switch off doesn't lift the setting/);
  });
});

describe('the editor text', () => {
  it('leaves out what the server keeps', () => {
    const text = editorText({
      name: 'translator', builtin: true, paused_reason: 'x', created_at: 'a', updated_at: 'b', updated_by: 'c', enabled: true,
    });
    assert.deepEqual(JSON.parse(text), { name: 'translator', enabled: true });
  });

  it('accepts a JSON object and says why anything else is refused', () => {
    assert.deepEqual(parseEditorText('{"name": "a"}'), { ok: true, value: { name: 'a' } });
    const broken = parseEditorText('{"name": ');
    assert.equal(broken.ok, false);
    assert.match(broken.ok ? '' : broken.error, /not valid JSON/);
    assert.deepEqual(parseEditorText('[1]'), { ok: false, error: 'The definition must be a JSON object.' });
    assert.deepEqual(parseEditorText('null'), { ok: false, error: 'The definition must be a JSON object.' });
  });

  it('starts a new agent from a definition that parses', () => {
    assert.equal(parseEditorText(NEW_AGENT_TEXT).ok, true);
  });
});

describe('saveDefinition', () => {
  it('sends the definition and returns the saved view', async () => {
    /** @type {unknown[]} */
    const seen = [];
    const request = async (/** @type {string} */ path, /** @type {RequestInit} */ init) => {
      seen.push([path, init.method, init.body]);
      return respond({ definition: { name: 'a' } })();
    };
    const outcome = await saveDefinition('PUT', '/api/agents/definitions/a', { name: 'a' }, request);
    assert.deepEqual(outcome, { ok: true, view: { definition: { name: 'a' } } });
    assert.deepEqual(seen, [['/api/agents/definitions/a', 'PUT', '{"name":"a"}']]);
  });

  it('brings every problem of a 422', async () => {
    const outcome = await saveDefinition('PUT', '/p', {}, respond({ detail: "The definition can't be saved: a; b", problems: ['a', 'b'] }, 422));
    assert.deepEqual(outcome, { ok: false, status: 422, message: "The definition can't be saved: a; b", problems: ['a', 'b'] });
  });

  it("brings the detail of a 403 that names the permission", async () => {
    const outcome = await saveDefinition('PUT', '/p', {}, respond({ detail: 'Naming x needs users:Manage. Missing permission: users:Manage' }, 403));
    assert.deepEqual(outcome, { ok: false, status: 403, message: 'Naming x needs users:Manage. Missing permission: users:Manage' });
  });

  it('reports a request that got no answer', async () => {
    const outcome = await saveDefinition('POST', '/p', {}, async () => {
      throw new TypeError('Failed to fetch');
    });
    assert.equal(outcome.ok, false);
    assert.equal(outcome.ok ? '' : outcome.status, undefined);
    assert.match(outcome.ok ? '' : outcome.message, /couldn't be reached/);
  });
});

describe('what the cards say', () => {
  it('says how many recent runs failed', () => {
    assert.equal(failureText({ window_hours: 24, ended: 0, failed: 0, failure_rate: null }), 'no run ended in the last 24 h');
    assert.equal(failureText({ window_hours: 24, ended: 8, failed: 2, failure_rate: 0.25 }), '2 of 8 failed in the last 24 h (25%)');
    assert.equal(failureText(undefined), 'unknown');
  });

  it('says what an agent spent against its budget', () => {
    assert.equal(spendText({ spent: 0.05, max_budget: 10, budget_duration: '30d', source: 'ledger', error: null }), '$0.0500 of $10.00 per 30d');
    assert.equal(spendText({ spent: null, max_budget: 10, budget_duration: null, source: 'litellm', error: 'x' }), 'unknown of $10.00');
    assert.equal(spendText({ spent: 1, max_budget: null, budget_duration: null, source: 'ledger', error: null }), '$1.00 spent, no budget');
    assert.equal(spendText(null), 'unknown');
  });
});
