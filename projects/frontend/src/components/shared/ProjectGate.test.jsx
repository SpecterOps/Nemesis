// @vitest-environment jsdom
// The project picker: a project the user only runs is marked so, and opens in Settings › Projects.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { describe, it, vi } from 'vitest';

import ProjectGate from './ProjectGate';

const setProjectId = vi.hoisted(() => vi.fn());
/** @param {string} name @param {string[]} permissions */
const myProject = (name, permissions) => ({ id: `id-${name}`, name, phase: 'active', permissions });
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    storedProjectId: '', lostProjectName: '', lostReason: '', setProjectId, canSystem: () => false,
    projects: [myProject('work', ['project:View', 'files:List']), myProject('run', ['project:View', 'project:ManageMembers'])],
  }),
}));

const Settings = () => <p>{`projects settings${useLocation().search}`}</p>;

const renderGate = () => render(
  <MemoryRouter initialEntries={['/files']}>
    <Routes>
      <Route path="/files" element={<ProjectGate />} />
      <Route path="/settings/projects" element={<Settings />} />
    </Routes>
  </MemoryRouter>,
);

describe('ProjectGate', () => {
  it('marks a project the user only runs, and opens it in Settings › Projects', async () => {
    renderGate();
    assert.equal(screen.getByRole('button', { name: /^work/ }).textContent, 'work');
    await userEvent.click(screen.getByRole('button', { name: /^run\s*Manage only/ }));
    assert.deepEqual(setProjectId.mock.calls, [['id-run']]);
    screen.getByText('projects settings?open=id-run');
  });

  it('stays on the page for a project with data to work with', async () => {
    setProjectId.mockClear();
    renderGate();
    await userEvent.click(screen.getByRole('button', { name: 'work' }));
    assert.deepEqual(setProjectId.mock.calls, [['id-work']]);
    assert.equal(screen.queryByText(/projects settings/), null);
  });
});
