// @vitest-environment jsdom
// The active project card: shows the active project, and switches it from a list in a dialog.
import assert from 'node:assert/strict';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { ActiveProjectCard } from './ProjectSelect';

const setProjectId = vi.hoisted(() => vi.fn());
const user = vi.hoisted(() => ({ value: /** @type {Record<string, unknown>} */ ({}) }));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => user.value }));

/** @param {string} name @param {string} [phase] */
const myProject = (name, phase = 'active') => ({
  id: `id-${name}`, name, phase, ends_at: '2027-01-31T00:00:00Z', raw_expunge_at: '2027-04-30T00:00:00Z', access_ends_at: '2027-01-31T00:00:00Z', permissions: [],
});

/** @param {ReturnType<typeof myProject>[]} projects @param {string} projectId */
const signedIn = (projects, projectId) => {
  user.value = { projectId, projects, projectsLoaded: true, setProjectId };
};

describe('ActiveProjectCard', () => {
  beforeEach(() => setProjectId.mockClear());

  it('shows the active project and changes it from the picker', async () => {
    signedIn([myProject('alpha'), myProject('beta'), myProject('old', 'retention')], 'id-alpha');
    render(<ActiveProjectCard />);
    screen.getByText('alpha');
    const summary = screen.getByTestId('project-summary').textContent ?? '';
    assert.match(summary, /Ends /);
    assert.match(summary, /Your access ends /);
    screen.getByText('Open');
    assert.equal(screen.queryByRole('dialog'), null);

    await userEvent.click(screen.getByRole('button', { name: 'Switch project' }));
    const dialog = screen.getByRole('dialog');
    const active = within(dialog).getByRole('button', { name: /^alpha/ });
    assert.equal(active.getAttribute('aria-current'), 'true');
    assert.equal(document.activeElement, active);
    within(dialog).getByText('Ended, in retention');
    within(dialog).getByText(/· read only$/);

    await userEvent.click(within(dialog).getByRole('button', { name: /^beta/ }));
    assert.deepEqual(setProjectId.mock.calls, [['id-beta']]);
    assert.equal(screen.queryByRole('dialog'), null);
  });

  it('keeps the active project when it is chosen again', async () => {
    signedIn([myProject('alpha'), myProject('beta')], 'id-alpha');
    render(<ActiveProjectCard />);
    await userEvent.click(screen.getByRole('button', { name: 'Switch project' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: /^alpha/ }));
    assert.equal(setProjectId.mock.calls.length, 0);
    assert.equal(screen.queryByRole('dialog'), null);
  });

  it('filters a long list by name', async () => {
    signedIn(['a1', 'a2', 'b1', 'b2', 'c1', 'c2'].map((n) => myProject(n)), 'id-a1');
    render(<ActiveProjectCard />);
    await userEvent.click(screen.getByRole('button', { name: 'Switch project' }));
    const filter = screen.getByRole('searchbox', { name: 'Filter projects' });
    assert.equal(document.activeElement, filter);
    await userEvent.type(filter, 'B');
    const names = within(screen.getByRole('list')).getAllByRole('button').map((b) => b.textContent?.slice(0, 2));
    assert.deepEqual(names, ['b1', 'b2']);
    await userEvent.type(filter, 'z');
    screen.getByText('No project matches.');
  });

  it('says so when the user has no project', () => {
    signedIn([], '');
    render(<ActiveProjectCard />);
    screen.getByText(/You have no project to work in/);
    assert.equal(screen.queryByRole('button'), null);
  });
});
