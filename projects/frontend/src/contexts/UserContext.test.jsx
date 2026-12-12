// @vitest-environment jsdom
// The signed-in user's projects and permissions: `can` answers for the active project only, and a request the server
// refuses because the access to that project ended loads the user again, so the pages ask for another project.
import assert from 'node:assert/strict';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import ProjectGate from '@/components/shared/ProjectGate';
import { getActiveProject } from '@/utils/activeProject';
import { apiFetch } from '@/utils/api';
import { formatDay } from '@/utils/projectLifecycle';
import { rememberedProject, rememberProject } from '@/utils/lostProject';
import { MemoryRouter } from 'react-router-dom';
import { UserProvider, useUser } from './UserContext';

/** @param {string} name @param {string[]} permissions */
const myProject = (name, permissions) => ({
  name, id: `id-${name}`, phase: 'active', ends_at: '2099-01-01T00:00:00Z', raw_expunge_at: '2099-04-01T00:00:00Z',
  access_ends_at: '2099-01-01T00:00:00Z', permissions, assistants_missing: [],
});

const auth = vi.hoisted(() => ({
  user: /** @type {any} any: a CurrentUser, rebuilt by each test */ (null),
  refresh: vi.fn(async () => {}),
  canSystem: (/** @type {string[]} */ ...names) => names.every((n) => ['tokens:Manage'].includes(n)),
}));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => auth }));

const Probe = () => {
  const { projectId, projectName, can, canAny, canSystem } = useUser();
  return (
    <p>
      {`project=${projectName} id=${projectId} upload=${can('files:Upload')} list=${can('files:List')} any=${canAny('findings:List', 'files:List')} tokens=${canSystem('tokens:Manage')}`}
    </p>
  );
};

beforeEach(() => {
  auth.user = {
    id: 'u1', username: 'lee', display_name: '', roles: ['Operator'], permissions: ['tokens:Manage'], has_password: true, sso: false,
    active_project_id: 'id-alpha',
    projects: [myProject('alpha', ['files:List', 'files:View']), myProject('beta', ['files:List', 'files:Upload'])],
  };
  auth.refresh.mockReset();
  globalThis.fetch = vi.fn(async () => new Response('{}', { status: 204 }));
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  localStorage.clear();
});

describe('UserProvider', () => {
  it('answers `can` for the active project, and names it on every request', () => {
    render(<UserProvider><Probe /></UserProvider>);
    screen.getByText('project=alpha id=id-alpha upload=false list=true any=true tokens=true');
    assert.equal(getActiveProject(), 'id-alpha');
  });

  it('keeps a renamed project active, showing its new name', () => {
    const view = render(<UserProvider><Probe /></UserProvider>);
    auth.user = { ...auth.user, projects: [{ ...auth.user.projects[0], name: 'alpha-2' }, auth.user.projects[1]] };
    view.rerender(<UserProvider><Probe /></UserProvider>);
    screen.getByText('project=alpha-2 id=id-alpha upload=false list=true any=true tokens=true');
    assert.equal(getActiveProject(), 'id-alpha');
  });

  it('saves the chosen project on the account by its id', async () => {
    const Chooser = () => {
      const { setProjectId } = useUser();
      return <button type="button" onClick={() => setProjectId('id-beta')}>beta</button>;
    };
    render(<UserProvider><Probe /><Chooser /></UserProvider>);
    fireEvent.click(screen.getByRole('button', { name: 'beta' }));
    screen.getByText('project=beta id=id-beta upload=true list=true any=true tokens=true');
    await waitFor(() => assert.equal(vi.mocked(globalThis.fetch).mock.calls.length, 1));
    const [url, init] = vi.mocked(globalThis.fetch).mock.calls[0];
    assert.equal(url, '/api/auth/me/project');
    assert.equal(init?.method, 'PUT');
    assert.deepEqual(JSON.parse(/** @type {string} */ (init?.body)), { project_id: 'id-beta' });
  });

  it('holds nothing of a project without an active one', () => {
    auth.user.active_project_id = null;
    render(<UserProvider><Probe /></UserProvider>);
    screen.getByText('project= id= upload=false list=false any=false tokens=true');
  });

  it('loads the user again when the server says the access to the active project ended', async () => {
    const view = render(<UserProvider><Probe /></UserProvider>);
    auth.refresh.mockImplementation(async () => {
      // The server no longer lists alpha
      auth.user = { ...auth.user, projects: [auth.user.projects[1]] };
    });
    globalThis.fetch = vi.fn(async () => Response.json({ detail: 'project_access_ended' }, { status: 403 }));
    await act(async () => {
      await apiFetch('/api/files');
    });
    await waitFor(() => assert.equal(auth.refresh.mock.calls.length, 1));
    // The new answer gives the user no active project: the pages show the gate, which says why
    view.rerender(<UserProvider><Probe /><MemoryRouter><ProjectGate /></MemoryRouter></UserProvider>);
    screen.getByText('project= id= upload=false list=false any=false tokens=true');
    screen.getByText((_, element) => element?.textContent === 'Your access to the project alpha has ended.');
    screen.getByRole('button', { name: /beta/ });
  });

  it('looks again when a GraphQL answer for the active project comes back, at most every half minute', async () => {
    const start = Date.now();
    const now = vi.spyOn(Date, 'now').mockReturnValue(start);
    render(<UserProvider><Probe /></UserProvider>);
    globalThis.fetch = vi.fn(async () => Response.json({ data: { files_enriched: [] } }));
    await apiFetch('/hasura/v1/graphql', { method: 'POST', body: '{}' });
    assert.equal(auth.refresh.mock.calls.length, 0);
    now.mockReturnValue(start + 31_000);
    await apiFetch('/hasura/v1/graphql', { method: 'POST', body: '{}' });
    await apiFetch('/hasura/v1/graphql', { method: 'POST', body: '{}' });
    assert.equal(auth.refresh.mock.calls.length, 1);
  });

  it('looks again the moment the access to the active project is due to end', () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
    auth.user.projects[0] = { ...auth.user.projects[0], access_ends_at: new Date(Date.now() + 5000).toISOString() };
    render(<UserProvider><Probe /></UserProvider>);
    vi.advanceTimersByTime(4000);
    assert.equal(auth.refresh.mock.calls.length, 0);
    vi.advanceTimersByTime(2500);
    assert.equal(auth.refresh.mock.calls.length, 1);
  });

  it('remembers the project worked in, and at the next sign-in names it, with why, when the server dropped it', () => {
    const first = render(<UserProvider><Probe /></UserProvider>);
    assert.deepEqual(rememberedProject('u1'), {
      id: 'id-alpha', name: 'alpha', ends_at: '2099-01-01T00:00:00Z', access_ends_at: '2099-01-01T00:00:00Z',
    });
    first.unmount();
    // The project ended since: the server lists it no more, nor as the active project
    const ended = '2026-01-02T00:00:00Z';
    rememberProject('u1', { id: 'id-alpha', name: 'alpha', ends_at: ended, access_ends_at: ended });
    auth.user = { ...auth.user, active_project_id: null, projects: [auth.user.projects[1]] };
    render(<UserProvider><MemoryRouter><ProjectGate /></MemoryRouter></UserProvider>);
    screen.getByText((_, element) => element?.textContent === `Your access to the project alpha has ended. The project ended on ${formatDay(ended)}.`);
  });

  it('asks for no project at sign-in when the one remembered is still reachable', () => {
    rememberProject('u1', { id: 'id-beta', name: 'beta' });
    auth.user.active_project_id = null;
    render(<UserProvider><Probe /><MemoryRouter><ProjectGate /></MemoryRouter></UserProvider>);
    screen.getByText('project= id= upload=false list=false any=false tokens=true');
    assert.equal(screen.queryByRole('alert'), null);
  });
});
