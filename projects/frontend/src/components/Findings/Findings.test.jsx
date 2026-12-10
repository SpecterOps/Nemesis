// @vitest-environment jsdom
// How a triage entry shows who wrote it (a person, the built-in agent, or an AI client via MCP) in the finding's
// details and the findings table, and that the finding's summary goes through the shared markdown rules.
import assert from 'node:assert/strict';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import FindingModal from './FindingModal';
import { TableRow } from './Table';
import TriageSourceLabel from './TriageSourceLabel';

vi.mock('./navigation', () => ({ useFileNavigation: () => () => {} }));

// What the signed-in user holds in the active project: who approves MCP actions, unless a test says otherwise
const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ username: 'analyst', can: (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n)) }),
}));

beforeEach(() => {
  me.held = ['findings:List', 'findings:View', 'mcp:ApproveActions'];
});

// The built-in agent's bot icon, by its colour (lucide drops its own class name when given one)
const BOT = 'svg.text-blue-500';

const MCP = {
  id: 9, value: 'needs_review', automated: true, username: 'dev-operator', explanation: 'Looks <b>odd</b>',
  confidence: null, true_positive_context: null, timestamp: '2026-12-08T10:00:00Z', action_id: 3,
};
const AGENT = { ...MCP, id: 8, username: 'triage-agent', action_id: null, explanation: 'Agent says so', confidence: 0.9 };
const HUMAN = { ...MCP, id: 7, automated: false, username: 'alice', action_id: null, explanation: null };

/** @param {Record<string, unknown> | null} triage @param {Record<string, unknown>} [more] */
const finding = (triage, more = {}) => ({
  finding_id: 39, finding_name: 'mcp_live_test', object_id: '11111111-2222-3333-4444-555555555555',
  origin_type: 'mcp', origin_name: 'claude', category: 'misc', severity: 5, created_at: '2026-12-08T09:00:00Z',
  files_enriched: { path: '/conf/tomcat-users.xml', agent_id: 'a', source: 's', magic_type: 'XML' },
  finding_triage_histories: triage ? [triage] : [],
  data: [{ type: 'string', data: 'no summary' }],
  ...more,
});

/** @param {import('react').ReactNode} ui */
const inRouter = (ui) => render(<MemoryRouter>{ui}</MemoryRouter>);

describe('TriageSourceLabel', () => {
  it('shows an MCP entry as "via MCP", linking to its action', () => {
    inRouter(<TriageSourceLabel entry={MCP} />);
    const link = screen.getByRole('link', { name: /via MCP \(action #3\)/ });
    assert.equal(link.getAttribute('href'), '/mcp-actions?id=3');
    assert.equal(screen.queryByText('(Automated)'), null);
  });

  it('shows the badge without a link to who cannot open the MCP Actions page', () => {
    me.held = ['findings:List', 'findings:View', 'findings:Triage'];
    inRouter(<TriageSourceLabel entry={MCP} />);
    screen.getByText(/via MCP \(action #3\)/);
    assert.equal(screen.queryByRole('link'), null);
  });

  it("shows the built-in agent's entry as (Automated), as before", () => {
    const { container } = inRouter(<TriageSourceLabel entry={AGENT} />);
    assert.equal(container.textContent, '(Automated)');
    assert.equal(screen.queryByRole('link'), null);
  });

  it("shows nothing more for a person's entry", () => {
    const { container } = inRouter(<TriageSourceLabel entry={HUMAN} />);
    assert.equal(container.textContent, '');
  });
});

describe('FindingModal', () => {
  /** @param {ReturnType<typeof finding>} f */
  const open = (f) => inRouter(<FindingModal isOpen onClose={() => {}} finding={f} canOpenFile />);

  it('shows an MCP triage with the username and a via-MCP link; its explanation as plain text', () => {
    open(finding(MCP));
    const dialog = screen.getByRole('dialog');
    within(dialog).getByText('dev-operator', { exact: false });
    assert.equal(within(dialog).getByRole('link', { name: /via MCP/ }).getAttribute('href'), '/mcp-actions?id=3');
    within(dialog).getByText('Looks <b>odd</b>');
    assert.equal(dialog.querySelector('b'), null);
  });

  it("shows the built-in agent's triage as (Automated), with no MCP link", () => {
    open(finding(AGENT));
    const dialog = screen.getByRole('dialog');
    within(dialog).getByText('(Automated)');
    assert.equal(within(dialog).queryByRole('link', { name: /MCP/ }), null);
  });

  it("shows a person's triage with neither label", () => {
    open(finding(HUMAN));
    const dialog = screen.getByRole('dialog');
    within(dialog).getByText('alice', { exact: false });
    assert.equal(within(dialog).queryByText('(Automated)'), null);
    assert.equal(within(dialog).queryByText(/via MCP/), null);
  });

  it("renders the finding's summary through the shared markdown rules: no external image, no HTML", () => {
    const summary = 'Found creds\n\n<script>alert(1)</script>\n\n![x](https://example.invalid/a.png)';
    const { container } = open(finding(null, { data: [{ type: 'finding_summary', metadata: { summary } }] }));
    assert.equal(container.querySelectorAll('img, script').length, 0);
    screen.getByText('https://example.invalid/a.png');
    screen.getByText('<script>alert(1)</script>');
  });
});

describe('the findings table row', () => {
  /** @param {ReturnType<typeof finding>} f */
  const row = (f) => inRouter(
    <TableRow finding={f} index={0} height={40} isTriageMode={false} isSelected={false} isChecked={false}
      onRowClick={() => {}} onTriage={() => {}} canOpenFile />,
  );

  it('marks an MCP triage with its own named icon', () => {
    const { container } = row(finding(MCP));
    screen.getByRole('img', { name: 'Triaged via MCP by dev-operator (action #3)' });
    assert.equal(container.querySelectorAll('[data-triage-source="mcp"]').length, 1);
    assert.equal(container.querySelectorAll(BOT).length, 0);
  });

  it("keeps the bot icon for the built-in agent's triage", () => {
    const { container } = row(finding(AGENT));
    assert.equal(container.querySelectorAll(BOT).length, 1);
    assert.equal(container.querySelectorAll('[data-triage-source="mcp"]').length, 0);
  });

  it("shows no source icon for a person's triage", () => {
    const { container } = row(finding(HUMAN));
    assert.equal(container.querySelectorAll(`${BOT}, [data-triage-source="mcp"]`).length, 0);
  });
});
