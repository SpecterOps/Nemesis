import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import {
  agentChoices, batchesPath, batchRequest, buildSelection, isBatchLive, NO_FIELDS, progressOf, selectionText,
  worstCaseText,
} from './batchModel.js';

/** @param {Record<string, unknown>} [definition] @param {Record<string, unknown>} [more] */
const view = (definition = {}, more = {}) => ({
  definition: { name: 'a', display_name: 'A', enabled: true, paused_reason: null, input_kind: 'object_id', ...definition },
  effective: { write_policy: {}, write_permissions: ['files:AddTransform'] },
  status: { enabled: true, paused_reason: null, global_pause: null, runnable: true, dispatch: null },
  spend: null, runs: null, problems: null,
  ...more,
});

const canAll = () => true;

describe('agentChoices', () => {
  it('offers only the agents that take the input kind', () => {
    const views = [view({ name: 'file-agent' }), view({ name: 'finding-agent', input_kind: 'finding_id' }), view({ name: 'text-agent', input_kind: 'text' })];
    assert.deepEqual(agentChoices(views, 'finding_id', canAll).map((c) => c.name), ['finding-agent']);
    assert.deepEqual(agentChoices(views, 'object_id', canAll).map((c) => c.name), ['file-agent']);
  });

  it('gives the reason an agent cannot be chosen now', () => {
    const views = [
      view({ name: 'ok' }),
      view({ name: 'off', enabled: false }),
      view({ name: 'paused' }, { status: { enabled: true, paused_reason: 'budget spent', global_pause: null, runnable: true, dispatch: null } }),
      view({ name: 'all' }, { status: { enabled: true, paused_reason: null, global_pause: 'maintenance', runnable: true, dispatch: null } }),
      view({ name: 'broken' }, { effective: null }),
    ];
    const can = (/** @type {string[]} */ ...names) => names.every((n) => n === 'files:AddTransform' || n === 'files:View');
    const byName = Object.fromEntries(agentChoices(views, 'object_id', can).map((c) => [c.name, c.reason]));
    assert.equal(byName.ok, null);
    assert.equal(byName.off, 'disabled');
    assert.equal(byName.paused, 'paused: budget spent');
    assert.match(String(byName.all), /all agents are paused/);
    assert.match(String(byName.broken), /can't run/);
  });

  it('leaves out the agents the user lacks a permission for', () => {
    const views = [
      view({ name: 'ok' }),
      view({ name: 'writer' }, { effective: { write_policy: {}, write_permissions: ['files:AddTransform', 'files:Tag'] } }),
      view({ name: 'runner', run_permission: 'assistants:RunTriage' }),
      view({ name: 'analyst', run_permission: 'assistants:RunAnalysis' }),
      view({ name: 'off-writer', enabled: false }, { effective: { write_policy: {}, write_permissions: ['files:Tag'] } }),
    ];
    const held = new Set(['files:AddTransform', 'files:View', 'assistants:RunAnalysis']);
    const can = (/** @type {string[]} */ ...names) => names.every((n) => held.has(n));
    assert.deepEqual(agentChoices(views, 'object_id', can).map((c) => c.name), ['ok', 'analyst']);
    // A file agent also needs files:View, a finding agent findings:View
    held.delete('files:View');
    assert.deepEqual(agentChoices(views, 'object_id', can), []);
    const findingAgent = view({ name: 'triage', input_kind: 'finding_id' }, { effective: { write_policy: {}, write_permissions: [] } });
    assert.deepEqual(agentChoices([findingAgent], 'finding_id', can), []);
    held.add('findings:View');
    assert.deepEqual(agentChoices([findingAgent], 'finding_id', can).map((c) => c.name), ['triage']);
  });
});

describe('buildSelection', () => {
  it('uses explicit ids alone', () => {
    const fields = { ...NO_FIELDS, extensions: 'txt' };
    assert.deepEqual(buildSelection('object_id', { objectIds: ['a', 'b'] }, fields), { object_ids: ['a', 'b'] });
    assert.deepEqual(buildSelection('finding_id', { findingIds: [1] }, fields), { finding_ids: [1] });
  });

  it('builds a file filter from the source and the filled fields only', () => {
    const fields = { ...NO_FIELDS, pathPrefix: ' /home ', extensions: 'txt, .md,', tags: 'a', hasFindings: /** @type {const} */ ('false') };
    assert.deepEqual(buildSelection('object_id', { filter: { source: 'host1' } }, fields), {
      source: 'host1', path_prefix: '/home', extensions: ['txt', '.md'], tags: ['a'], has_findings: false,
    });
    assert.deepEqual(buildSelection('object_id', {}, NO_FIELDS), {});
  });

  it('builds a finding filter', () => {
    const fields = { ...NO_FIELDS, categories: 'credential', minSeverity: '0', untriagedOnly: true, triageValues: ['needs_review'] };
    assert.deepEqual(buildSelection('finding_id', { filter: { source: 's' } }, fields), {
      source: 's', categories: ['credential'], min_severity: 0, untriaged_only: true, triage_values: ['needs_review'],
    });
  });
});

describe('batchRequest', () => {
  it('sends the translator language as input, only when given', () => {
    assert.deepEqual(batchRequest({ selection: {}, rerun: true, targetLanguage: ' French ', dryRun: true }), {
      selection: {}, input: { target_language: 'French' }, rerun: true, dry_run: true,
    });
    assert.deepEqual(batchRequest({ selection: {}, rerun: false, dryRun: false }).input, {});
  });
});

describe('text helpers', () => {
  it('describes a selection', () => {
    assert.equal(selectionText({ source: 'h', extensions: ['txt', 'md'], has_findings: true, rerun: true }), 'source: h; extensions: txt, md; with findings; rerun');
    assert.equal(selectionText({ object_ids: ['a', 'b'], rerun: false }), '2 files chosen by id');
    assert.equal(selectionText({ finding_ids: [1], rerun: false }), '1 findings chosen by id');
    assert.equal(selectionText({ rerun: false }), 'everything in the project');
    assert.equal(selectionText({ untriaged_only: true, min_severity: 5 }), 'severity at least: 5; untriaged only');
  });

  it('prices the worst case, or says it cannot', () => {
    const base = { model: 'm', tokens_per_run: 100, tokens: 20000, price_per_token: null, currency: 'USD' };
    assert.equal(worstCaseText({ ...base, price: 1.5, price_unavailable: null }), '20,000 tokens, at most $1.50');
    assert.equal(worstCaseText({ ...base, price: 0.0123, price_unavailable: null }), '20,000 tokens, at most $0.0123');
    assert.equal(worstCaseText({ ...base, price: null, price_unavailable: 'no admin key' }), '20,000 tokens; the price is unavailable: no admin key');
  });

  it('builds the list path and knows which statuses are live', () => {
    assert.equal(batchesPath({ agent: ' x ', status: 'running', offset: 50 }), '/api/agent-batches?agent=x&status=running&limit=50&offset=50');
    assert.equal(batchesPath({}), '/api/agent-batches?limit=50');
    assert.deepEqual(['running', 'stopped', 'completed', 'cancelled'].map(isBatchLive), [true, true, false, false]);
  });
});

describe('progressOf', () => {
  it('counts the runs that ended and shares the bar', () => {
    const p = progressOf({ queued: 2, running: 1, succeeded: 5, failed: 2 });
    assert.equal(p.total, 10);
    assert.equal(p.finished, 7);
    assert.equal(p.segments.find((s) => s.status === 'succeeded')?.percent, 50);
  });

  it('copes with no counts', () => {
    assert.deepEqual(progressOf(undefined).finished, 0);
    assert.equal(progressOf({}).segments[0].percent, 0);
  });
});
