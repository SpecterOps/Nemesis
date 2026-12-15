import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { holdsAll, holdsAny } from './permissions.js';
import { hasAnyAccess, PAGE_ACCESS, pageAllowed, refusalText } from './pageAccess.js';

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

describe('refusalText', () => {
  it('names the project only for a page of its data', () => {
    assert.equal(refusalText('findings', true), "You don't have access to findings in this project. Ask its project manager.");
    assert.equal(refusalText('YARA rules', false), "You don't have access to YARA rules.");
  });
});
