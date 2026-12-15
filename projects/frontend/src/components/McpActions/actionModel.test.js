// What the approval page makes of the API's actions: narrowing, untrusted text, links, status and caller lines.
import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import {
  actionLinks,
  blockText,
  callerText,
  detailsExpired,
  fileId,
  findingCount,
  findingHref,
  findingId,
  hidesFindings,
  oneLine,
  parseAction,
  parseActionPage,
  parseBulkOutcomes,
  statusFilter,
  statusOf,
  valueText,
} from './actionModel.js';

const OBJECT_ID = '11111111-2222-3333-4444-555555555555';

/** @param {Record<string, unknown>} [overrides] */
const raw = (overrides = {}) => ({
  id: 7,
  created_at: '2026-12-08T10:00:00Z',
  tool_name: 'triage_finding',
  arguments: { finding_ids: [1, 2], value: 'false_positive' },
  summary: 'Triage 2 findings as false_positive',
  user_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  username: 'alice',
  principal_kind: 'user',
  credential_kind: 'api',
  token_project_ids: null,
  token_project_names: null,
  client_label: null,
  agent_name: null,
  agent_run_id: null,
  project_id: '00000000-0000-0000-0000-000000000001',
  project_name: 'default',
  policy: 'approve',
  status: 'pending',
  running: false,
  decided_by_user_id: null,
  decided_by: null,
  decided_at: null,
  decision_note: null,
  executed_at: null,
  result: null,
  error: null,
  downstream_ref: null,
  expires_at: '2026-12-11T10:00:00Z',
  can_decide: true,
  can_approve: true,
  ...overrides,
});

/** @param {Record<string, unknown>} [overrides] */
const action = (overrides) => {
  const parsed = parseAction(raw(overrides));
  assert.ok(parsed);
  return parsed;
};

describe('parsing what the API sent', () => {
  it('keeps a well-formed action', () => {
    const a = action();
    assert.equal(a.id, 7);
    assert.equal(a.can_decide, true);
    assert.equal(a.can_approve, true);
    assert.deepEqual(a.arguments, { finding_ids: [1, 2], value: 'false_positive' });
  });

  it('refuses something without a usable id, and narrows the wrong types', () => {
    assert.equal(parseAction(null), null);
    assert.equal(parseAction({ id: '7' }), null);
    assert.equal(parseAction({ id: 0 }), null);
    const a = parseAction({ id: 3, summary: 42, arguments: ['x'], can_decide: 'yes', can_approve: 'yes', running: 1, token_project_ids: ['p', 5], token_project_names: 'p' });
    assert.ok(a);
    assert.equal(a.summary, '');
    assert.deepEqual(a.arguments, {});
    assert.equal(a.can_decide, false);
    assert.equal(a.can_approve, false);
    assert.equal(a.running, false);
    assert.deepEqual(a.token_project_ids, ['p']);
    assert.equal(a.token_project_names, null);
  });

  it('reads when an action\'s details expired, and nothing else as expired', () => {
    const stripped = action({ status: 'executed', arguments: {}, summary: '[expired]', content_expired_at: '2026-12-09T03:00:00Z' });
    assert.equal(stripped.content_expired_at, '2026-12-09T03:00:00Z');
    assert.equal(detailsExpired(stripped), true);
    assert.equal(detailsExpired(action()), false); // a server that doesn't send the field
    assert.equal(detailsExpired(action({ content_expired_at: null })), false);
    assert.equal(detailsExpired(action({ content_expired_at: 12 })), false); // not a timestamp: not expired
  });

  it('reads a page and the bulk outcomes', () => {
    const page = parseActionPage({ actions: [raw(), { bad: true }], total: 61, next_before: 7 });
    assert.equal(page.actions.length, 1);
    assert.equal(page.total, 61);
    assert.equal(page.nextBefore, 7);
    assert.deepEqual(parseActionPage(null), { actions: [], total: 0, nextBefore: null });
    const outcomes = parseBulkOutcomes({
      results: [
        { id: 1, ok: true, status_code: 200, detail: null, action: raw({ id: 1, status: 'executed' }) },
        { id: 2, ok: false, status_code: 409, detail: 'gone', action: null },
        'junk',
      ],
    });
    assert.equal(outcomes.length, 2);
    assert.equal(outcomes[0].action?.status, 'executed');
    assert.deepEqual(outcomes[1], { id: 2, ok: false, statusCode: 409, detail: 'gone', action: null });
  });

  it('defaults the status filter to waiting', () => {
    assert.equal(statusFilter(null), 'pending');
    assert.equal(statusFilter('bogus'), 'pending');
    assert.equal(statusFilter('all'), 'all');
    assert.equal(statusFilter('executed'), 'executed');
  });
});

describe('untrusted text', () => {
  it('shows bidi overrides, controls and invisible characters on one line as code points', () => {
    const shown = oneLine('Tag file\u202E fdp.exe\u202C\u200B\u0007\nnext');
    assert.equal(shown, 'Tag file⟨U+202E⟩ fdp.exe⟨U+202C⟩⟨U+200B⟩⟨U+0007⟩⟨U+000A⟩next');
    for (const ch of ['\u202E', '\u2066', '\u200F', '\u061C', '\uFEFF']) {
      assert.ok(!oneLine(`a${ch}b`).includes(ch), JSON.stringify(ch));
    }
  });

  it('cuts a long line', () => {
    const shown = oneLine('x'.repeat(1000), 300);
    assert.equal(shown.length, 301);
    assert.ok(shown.endsWith('…'));
  });

  it('keeps newlines and tabs in a block, and escapes the rest', () => {
    assert.equal(blockText('a\n\tb\u202Ec\r'), 'a\n\tb⟨U+202E⟩c⟨U+000D⟩');
    assert.equal(valueText({ a: '\u202E' }), '{\n  "a": "⟨U+202E⟩"\n}');
    assert.equal(valueText('<b>x</b>'), '<b>x</b>');
  });
});

describe('links', () => {
  it('links a file only for a UUID object_id', () => {
    assert.deepEqual(actionLinks({ object_id: OBJECT_ID }).files, [{ id: OBJECT_ID, href: `/files/${OBJECT_ID}` }]);
    for (const bad of ['not-a-uuid', `${OBJECT_ID}/../../admin`, `javascript:alert(1)//${OBJECT_ID}`, 'https://evil.example', 5, null]) {
      assert.deepEqual(actionLinks({ object_id: bad }).files, [], String(bad));
    }
    assert.equal(fileId(` ${OBJECT_ID}`), null);
  });

  it('links findings only for positive integer ids, once each', () => {
    const links = actionLinks({ finding_ids: [1, '2', 2, -3, 0, 1.5, '4 OR 1=1', 'javascript:alert(1)', { id: 5 }], finding_id: 9 });
    assert.deepEqual(links.findings.map((f) => f.id), [9, 1, 2]);
    assert.equal(links.findings[1].href, findingHref(1));
    assert.equal(findingHref(1), '/findings?triage_state=all&selected=1&modal=true');
    assert.equal(findingId('01'), null);
    assert.equal(findingId(Number.MAX_SAFE_INTEGER + 2), null);
  });

  it('caps the links and counts the rest', () => {
    const links = actionLinks({ finding_ids: Array.from({ length: 120 }, (_, i) => i + 1) });
    assert.equal(links.findings.length, 50);
    assert.equal(links.more, 70);
  });

  it('gives an unknown shape no links', () => {
    assert.deepEqual(actionLinks({ url: 'https://evil.example', files: [OBJECT_ID] }), { files: [], findings: [], more: 0 });
  });
});

describe('status, caller and weight', () => {
  it('names running, waiting and finished actions', () => {
    assert.deepEqual(statusOf(action({ running: true })), { label: 'Running', tone: 'running' });
    assert.equal(statusOf(action()).label, 'Waiting for a decision');
    assert.equal(statusOf(action({ status: 'awaiting_upload' })).label, 'Waiting for upload');
    assert.equal(statusOf(action({ status: 'failed' })).tone, 'bad');
    assert.equal(statusOf(action({ status: 'weird\u202E' })).label, 'weird⟨U+202E⟩');
  });

  it('describes the caller', () => {
    assert.equal(callerText(action()), 'alice (API token)');
    assert.equal(
      callerText(action({ principal_kind: 'service', username: 'svc', client_label: 'claude\u202Ecode', agent_name: 'triager' })),
      'service account svc (client claude⟨U+202E⟩code, agent triager, API token)',
    );
  });

  it('counts the findings and spots a false-positive triage', () => {
    assert.equal(findingCount(action()), 2);
    assert.equal(findingCount(action({ arguments: { finding_id: 3 } })), 1);
    assert.equal(findingCount(action({ tool_name: 'tag_file', arguments: { object_id: OBJECT_ID } })), 0);
    assert.equal(hidesFindings(action()), true);
    assert.equal(hidesFindings(action({ arguments: { finding_ids: [1], value: 'true_positive' } })), false);
  });
});
