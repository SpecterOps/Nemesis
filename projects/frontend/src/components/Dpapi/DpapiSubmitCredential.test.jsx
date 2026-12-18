// @vitest-environment jsdom
// The DPAPI credential form shows only while the active project takes data; otherwise only why not.
import assert from 'node:assert/strict';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, it, vi } from 'vitest';

import DpapiSubmitCredential from './DpapiSubmitCredential';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));
const user = vi.hoisted(() => ({
  projectId: 'id-alpha', projectsLoaded: true,
  projects: /** @type {{ id: string, name: string, phase: string }[]} */ ([]),
  can: () => true,
}));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => user }));

/** @param {string} phase of the active project */
const renderForm = (phase) => {
  user.projectId = 'id-alpha';
  user.projects = [{ id: 'id-alpha', name: 'alpha', phase }];
  render(<DpapiSubmitCredential />);
};

afterEach(cleanup);

describe('DpapiSubmitCredential', () => {
  it('shows the form for an active project', () => {
    renderForm('active');
    screen.getByRole('button', { name: /Submit Credential/ });
    screen.getByLabelText('Credential Type');
  });

  it('shows no form, only why, for a project that has ended', () => {
    renderForm('retention');
    screen.getByText('alpha has ended and takes no new data.');
    assert.equal(screen.queryByRole('button', { name: /Submit Credential/ }), null);
    assert.equal(screen.queryByLabelText('Credential Type'), null);
  });

  it('shows no form when there is no project to work in', () => {
    user.projectId = '';
    user.projects = [];
    render(<DpapiSubmitCredential />);
    screen.getByText(/You have no project to work in/);
    assert.equal(screen.queryByRole('button', { name: /Submit Credential/ }), null);
  });
});
