// @vitest-environment jsdom
// Which Settings sections each user sees: only those whose permissions they hold.
import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { holdsAll, holdsAny } from '@/utils/permissions';
import { SECTIONS, sectionShown } from './SettingsPage';

/**
 * The ids of the sections shown to a user with SYSTEM permissions, PROJECT ones in the active project, and
 * MANAGED_IN: the projects where they hold project:ManageMembers.
 * @param {string[]} system
 * @param {string[]} [project]
 * @param {{ llm?: boolean, managesMembers?: boolean }} [options]
 */
const shown = (system, project = [], { llm = true, managesMembers = false } = {}) => {
  const user = /** @type {import('@/contexts/AuthContext').CurrentUser} */ ({
    id: 'u', username: 'u', display_name: '', roles: [], permissions: system, has_password: true, sso: false,
    projects: [/** @type {any} any: only `permissions` is read */ ({ id: 'id-alpha', name: 'alpha', permissions: managesMembers ? ['project:ManageMembers'] : [] })],
  });
  const checks = { can: holdsAll(project), canAny: holdsAny(project), canInSomeProject: holdsAll([...project, ...(managesMembers ? ['project:ManageMembers'] : [])]), canSystem: holdsAll(system) };
  return SECTIONS.filter((s) => sectionShown(s, user, checks, { llm, monitoring: false, containerUploads: true })).map((s) => s.id);
};

describe('the Settings sections', () => {
  it('shows a Member their account, their projects and nothing of the system', () => {
    assert.deepEqual(shown(['tokens:Manage', 'connectors:Manage']), ['profile', 'password', 'tokens', 'connections', 'projects', 'version']);
  });

  it('shows the access and system sections to those who hold their permissions', () => {
    const admin = [
      'users:Manage', 'groups:Manage', 'roles:Manage', 'projects:ManageGlobalAccess', 'projects:Create',
      'tools:ManageGlobal', 'settings:Manage', 'system:Read', 'system:Operate', 'system:Reset',
      'tokens:Manage', 'connectors:Manage',
    ];
    assert.deepEqual(shown(admin), [
      'profile', 'password', 'tokens', 'connections', 'accounts', 'groups', 'projects', 'global-access', 'roles', 'tools',
      'alerts', 'agents', 'connectors', 'symbol-stores', 'data', 'version',
    ]);
  });

  it('shows Global access grants to those who give global access grants or system roles', () => {
    assert.ok(shown(['projects:ManageGlobalAccess']).includes('global-access'));
    assert.ok(shown(['users:Manage']).includes('global-access'));
    assert.ok(!shown(['tokens:Manage']).includes('global-access'));
  });

  it('groups the account sections under Your Account', () => {
    assert.deepEqual([...new Set(SECTIONS.filter((s) => ['profile', 'password', 'tokens', 'connections'].includes(s.id)).map((s) => s.group))], ['Your Account']);
  });

  it('shows the roles to someone who gives them in a project, and the agents to someone who runs them', () => {
    assert.ok(shown([], [], { managesMembers: true }).includes('roles'));
    assert.ok(!shown([]).includes('roles'));
    assert.ok(shown([], ['assistants:RunAnalysis']).includes('agents'));
    assert.ok(shown([], ['assistants:RunTriage']).includes('agents'));
    assert.ok(!shown([], ['assistants:RunTriage'], { llm: false }).includes('agents'));
    assert.ok(!shown([], ['assistants:RunAnalysis'], { llm: false }).includes('agents'));
  });
});
