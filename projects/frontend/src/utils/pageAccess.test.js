import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { holdsAll, holdsAny } from './permissions.js';
import { askText, hasAnyAccess, meetsAny, PAGE_ACCESS, pageAllowed, pageRequirements, scopeText } from './pageAccess.js';

/**
 * The checks of a user holding PROJECT permissions in the active project (their only one) and SYSTEM ones through
 * their role.
 * @param {string[]} project
 * @param {string[]} [system]
 */
const holding = (project, system = []) => ({
  can: holdsAll(project), canAny: holdsAny(project), canInSomeProject: holdsAll(project), canSystem: holdsAll(system),
});

/** @param {import('./pageAccess.js').Checks} checks */
const pages = (checks) => Object.keys(PAGE_ACCESS).filter((path) => pageAllowed(path, checks));

describe('pageAllowed', () => {
  it('shows nothing of a project to a user with no permission there, whatever their system role', () => {
    assert.deepEqual(pages(holding([], ['users:Manage', 'system:Read'])), []);
  });

  it('shows the YARA rules to who views them in the active project', () => {
    assert.deepEqual(pages(holding(['yara:View'])), ['/yara-rules']);
    // Reading files is not enough, nor viewing the rules in another project
    assert.equal(pageAllowed('/yara-rules', holding(['files:View'])), false);
    const elsewhere = { ...holding([]), canInSomeProject: holdsAll(['yara:View']) };
    assert.equal(pageAllowed('/yara-rules', elsewhere), false);
  });

  it('shows every page to a Lead', () => {
    const lead = [
      'files:List', 'files:View', 'files:Download', 'files:Upload', 'findings:List', 'findings:View', 'credentials:ViewDpapi',
      'credentials:ViewChromium', 'reports:View', 'assistants:Chat', 'assistants:RunAnalysis', 'mcp:ApproveActions',
      'yara:View',
    ];
    assert.deepEqual(pages(holding(lead)), Object.keys(PAGE_ACCESS));
  });

  it('shows a files viewer no upload page, no findings and no credentials', () => {
    assert.deepEqual(pages(holding(['files:List', 'files:View', 'files:Download'])), [
      '/files', '/search', '/file-browser',
    ]);
  });

  it('shows the credentials page for any one of its tabs', () => {
    assert.deepEqual(pages(holding(['credentials:SubmitDpapi'])), ['/chrome-dpapi']);
    assert.deepEqual(pages(holding(['credentials:ViewChromium'])), ['/chrome-dpapi']);
  });

  it('shows the MCP actions only to who approves them in the active project', () => {
    assert.deepEqual(pages(holding(['mcp:ApproveActions'])), ['/mcp-actions']);
    assert.equal(pageAllowed('/mcp-actions', holding(['findings:Create', 'findings:Triage', 'files:Tag'])), false);
    // Holding it in another project is not enough
    const elsewhere = { ...holding([]), canInSomeProject: holdsAll(['mcp:ApproveActions']) };
    assert.equal(pageAllowed('/mcp-actions', elsewhere), false);
  });

  it('lets anyone reach a page that needs no project permission', () => {
    assert.equal(pageAllowed('/settings', holding([])), true);
    assert.equal(pageAllowed('/help', holding([])), true);
    // The dashboard is every user's landing page
    assert.equal(pageAllowed('/', holding([])), true);
  });
});

describe('hasAnyAccess', () => {
  it('is true with system permissions or a project', () => {
    assert.equal(hasAnyAccess({ permissions: [], projects: [] }), false);
    assert.equal(hasAnyAccess({ permissions: ['tokens:Manage'], projects: [] }), true);
    assert.equal(hasAnyAccess({ permissions: [], projects: [{}] }), true);
  });
});

describe('pageRequirements', () => {
  it('lists the project permissions a page needs, any one of them enough', () => {
    assert.deepEqual(pageRequirements('/mcp-actions'), [{ permission: 'mcp:ApproveActions', scope: 'project' }]);
    assert.deepEqual(pageRequirements('/agent-runs').map((r) => r.permission), ['assistants:RunAnalysis', 'assistants:RunTriage']);
    assert.deepEqual(pageRequirements('/settings'), []);
  });
});

describe('meetsAny', () => {
  /** @type {import('./pageAccess.js').Requirement[]} */
  const globalAccess = [
    { permission: 'projects:ManageGlobalAccess', scope: 'system' },
    { permission: 'users:Manage', scope: 'system' },
  ];

  it('is met by any one requirement, each checked where it must be held', () => {
    assert.equal(meetsAny(globalAccess, holding([], ['users:Manage'])), true);
    assert.equal(meetsAny([{ permission: 'files:List', scope: 'project' }], holding(['files:List'])), true);
    assert.equal(meetsAny([{ permission: 'project:ManageMembers', scope: 'some-project' }], holding(['project:ManageMembers'])), true);
  });

  it('is not met by the permission held in the wrong place', () => {
    // An operator: project permissions, no system role
    assert.equal(meetsAny(globalAccess, holding(['files:List', 'users:Manage'])), false);
    assert.equal(meetsAny([{ permission: 'files:List', scope: 'project' }], holding([], ['files:List'])), false);
  });

  it('is met when nothing is required', () => {
    assert.equal(meetsAny([], holding([])), true);
  });
});

describe('scopeText', () => {
  it('says where the permission must be held', () => {
    assert.equal(scopeText('system'), 'through a system role');
    assert.equal(scopeText('project'), 'in the active project');
    assert.equal(scopeText('project', 'red-team'), 'in the project red-team');
    assert.equal(scopeText('some-project', 'red-team'), 'in at least one project');
  });
});

describe('askText', () => {
  it('sends a system permission to an administrator, a project one to the project manager too', () => {
    assert.match(askText([{ permission: 'users:Manage', scope: 'system' }]), /^Ask an administrator/);
    assert.match(askText([{ permission: 'users:Manage', scope: 'system' }, { permission: 'project:ManageMembers', scope: 'some-project' }]), /project's manager/);
  });
});
