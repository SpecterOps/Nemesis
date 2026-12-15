// @vitest-environment jsdom
// The Projects page against a stubbed API: creating a project with an end date, its first Lead and its tools; a
// project's details by what the user may do there; changing its dates, deleting its data.
import assert from 'node:assert/strict';
import { fireEvent, render as renderBare, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import { endOfDay, formatDay, monthAfter, toDateInput } from '@/utils/projectLifecycle';
import { startOfDay } from './access';
import ProjectsTab from './ProjectsTab';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const reloadProjects = vi.hoisted(() => vi.fn(async () => {}));
// The user's system permissions, and their projects as /auth/me lists them (for the people a Lead is chosen from)
const setProjectId = vi.hoisted(() => vi.fn());
const me = vi.hoisted(() => ({ system: /** @type {string[]} */ ([]), managesMembers: true, active: 'id-alpha' }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    reloadProjects,
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
    projects: [
      { id: 'id-alpha', name: 'alpha', permissions: me.managesMembers ? ['project:ManageMembers'] : [] },
      { id: 'id-beta', name: 'beta', permissions: ['files:List'] },
    ],
    projectId: me.active,
    setProjectId,
    userId: 'u-me',
  }),
}));

/** What a Lead holds in a project (project permissions; the tools' do not matter here) */
const LEAD = ['project:View', 'project:ManageMembers', 'project:ManageTools', 'project:ManageDates', 'project:DeleteData', 'files:List'];

const DAY = 24 * 60 * 60 * 1000;
/** @param {number} days from now */
const at = (days) => new Date(Date.now() + days * DAY).toISOString();
/** @param {number} days from now, as a date input's value */
const day = (days) => toDateInput(at(days));

/**
 * A project as GET /api/projects lists it. Its id follows its name unless given: the API and the page's address
 * name a project by its id, people by its name.
 * @param {Record<string, unknown>} overrides
 */
const project = (overrides = {}) => ({
  name: 'alpha',
  id: `id-${typeof overrides.name === 'string' ? overrides.name : 'alpha'}`,
  description: 'First',
  starts_at: at(-10),
  ends_at: at(30),
  raw_retention_days: 90,
  retained_retention_days: 365,
  raw_expunge_at: at(120),
  retained_expunge_at: at(395),
  phase: 'active',
  created_at: at(-10),
  members: 2,
  permissions: LEAD,
  access_ends_at: at(30),
  ...overrides,
});

/** @typedef {{ method?: string, body?: any }} Sent any: each request has its own body */
/** @type {{ path: string, method: string, body: any }[]} */
let sent;

/**
 * Serve PROJECTS from GET /api/projects, other GETs from GETS (else []), and record every other request, answering
 * it with `answer` (which may throw).
 * @param {ReturnType<typeof project>[]} projects
 * @param {(path: string, method: string) => unknown} [answer]
 * @param {Record<string, unknown>} [gets]
 */
const serve = (projects, answer = () => project(), gets = {}) => {
  sent = [];
  vi.mocked(apiJson).mockImplementation(async (path, /** @type {Sent} */ { method = 'GET', body } = {}) => {
    if (method === 'GET') {
      return path === '/api/projects' || path === '/api/projects?include_closed=true'
        ? projects
        : (/** @type {Record<string, unknown>} */ (gets))[path] ?? [];
    }
    sent.push({ path, method, body });
    return answer(path, method);
  });
};

/** A web-api refusal, as apiJson throws it. @param {number} status @param {string} detail */
const refusal = (status, detail) => Object.assign(new Error(detail), { status });

/** @param {string} label @param {string} value @param {HTMLElement} [inside] the dialog, for a field the page has too */
const fill = (label, value, inside) =>
  fireEvent.change((inside ? within(inside) : screen).getByLabelText(label), { target: { value } });

const RAW = 'Keep data for (days after the end)';

/** Open a project's page from the list. @param {string} [name] */
const openDetails = async (name = 'alpha') => {
  await userEvent.click(await screen.findByRole('button', { name: `Details of ${name}` }));
};

/** The cards of the project page shown under its header, in order */
const parts = () => ['Access grants', 'Tools', 'Alerts', 'History', 'Delete project data'].filter((name) => screen.queryByRole('region', { name }));

/** The always-open form of the project's name and dates */
const settingsForm = () => screen.queryByRole('form', { name: 'Project settings' });

/** The dialog opened on a project's page, if any */
const over = () => screen.queryByRole('dialog');

/** Where the app is, for the tests to read */
const Address = () => {
  const { pathname, search } = useLocation();
  return <span data-testid="address">{pathname + search}</span>;
};
const address = () => screen.getByTestId('address').textContent;

/** The page in the app's router, at ENTRY. @param {import('react').ReactElement} ui @param {string} [entry] */
const render = (ui, entry = '/settings/projects') =>
  renderBare(
    <MemoryRouter initialEntries={[entry]}>
      <Routes><Route path="/settings/:section/:itemId?/:tab?" element={ui} /></Routes>
      <Address />
    </MemoryRouter>,
  );

/** GET /api/workspaces: the tools with what they do */
const CATALOGUE = [{
  name: 'file_triage', title: 'File Triage', tools: [
    { name: 'files', title: 'Files', description: 'Browse the files', sends_data_out: false, default_in_project: true, enabled: true },
    { name: 'assistants', title: 'AI assistants', description: 'Chat about the data', sends_data_out: true, default_in_project: false, enabled: false },
  ],
}];

/** Open the dialog that creates a project */
const addProject = async () => userEvent.click(await screen.findByRole('button', { name: 'Add project' }));

beforeEach(() => {
  me.system = ['projects:Create'];
  me.managesMembers = true;
  me.active = 'id-alpha';
  setProjectId.mockClear();
  vi.mocked(apiJson).mockReset();
  reloadProjects.mockClear();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('the list', () => {
  it('opens the project whose id is in its address', async () => {
    serve([project()]);
    render(<ProjectsTab />, '/settings/projects/id-alpha');
    await screen.findByRole('region', { name: 'Access grants' });
    screen.getByRole('heading', { name: 'alpha' });
    // The project's page stands in place of the list
    assert.equal(screen.queryByRole('button', { name: 'Details of alpha' }), null);
  });

  it('keeps a renamed project open at the same address, under its new name', async () => {
    serve([project({ id: 'id-alpha', name: 'renamed' })]);
    render(<ProjectsTab />, '/settings/projects/id-alpha');
    await screen.findByRole('region', { name: 'Access grants' });
    screen.getByRole('heading', { name: 'renamed' });
  });

  it('opens nothing for a project name in the address: only an id', async () => {
    serve([project()]);
    render(<ProjectsTab />, '/settings/projects/alpha');
    await screen.findByText("That project doesn't exist, or you have no access to it.");
    screen.getByRole('button', { name: 'Details of alpha' });
  });

  it('says so when the project in the address is not among the projects', async () => {
    serve([project()]);
    render(<ProjectsTab />, '/settings/projects/id-gone');
    await screen.findByText("That project doesn't exist, or you have no access to it.");
    screen.getByRole('button', { name: 'Details of alpha' });
  });

  it('searches the projects by name, description or phase', async () => {
    serve([project(), project({ id: 'id-beta', name: 'beta', description: 'Client network' }), project({ id: 'id-old', name: 'old', phase: 'retention', ends_at: at(-5), raw_expunge_at: at(85) })]);
    render(<ProjectsTab />);
    await screen.findByRole('button', { name: 'Details of alpha' });
    const box = screen.getByRole('searchbox', { name: 'Search projects' });
    await userEvent.type(box, 'client');
    screen.getByRole('button', { name: 'Details of beta' });
    assert.equal(screen.queryByRole('button', { name: 'Details of alpha' }), null);
    await userEvent.clear(box);
    await userEvent.type(box, 'retention');
    screen.getByRole('button', { name: 'Details of old' });
    assert.equal(screen.queryByRole('button', { name: 'Details of beta' }), null);
    await userEvent.clear(box);
    await userEvent.type(box, 'zzz');
    screen.getByText('Nothing matches “zzz”.');
  });

  it("marks the user's active project, and only that one", async () => {
    serve([project(), project({ name: 'beta' })]);
    render(<ProjectsTab />);
    const alpha = /** @type {HTMLElement} */ ((await screen.findByRole('button', { name: 'Details of alpha' })).closest('li'));
    const beta = /** @type {HTMLElement} */ (screen.getByRole('button', { name: 'Details of beta' }).closest('li'));
    within(alpha).getByText('Active project');
    assert.equal(within(beta).queryByText('Active project'), null);
  });

  it('shows each project with its phase, end date and the date its data is deleted', async () => {
    serve([project(), project({ name: 'old', phase: 'retention', ends_at: at(-5), raw_expunge_at: at(85) })]);
    render(<ProjectsTab />);
    const alpha = /** @type {HTMLElement} */ ((await screen.findByText('alpha')).closest('li'));
    await userEvent.hover(within(alpha).getByText('Open'));
    await screen.findByText('This project is open: you can add files and other data to it until its end date.');
    within(alpha).getByText(`Ends ${formatDay(at(30))} · Data to be deleted ${formatDay(at(120))} · Your access ends ${formatDay(at(30))}`);
    const old = /** @type {HTMLElement} */ (screen.getByText('old').closest('li'));
    within(old).getByText('Ended, in retention');
    within(old).getByText(`Ended ${formatDay(at(-5))} · Data to be deleted ${formatDay(at(85))} · Your access ends ${formatDay(at(30))}`);
  });

  it('says a project whose data was deleted early closed early, with no future end date', async () => {
    serve([project({ phase: 'expunged', ends_at: at(20), raw_expunge_at: at(110), access_ends_at: null })]);
    render(<ProjectsTab />);
    const row = /** @type {HTMLElement} */ ((await screen.findByText('alpha')).closest('li'));
    within(row).getByText('Closed early · Data deleted early');
    assert.equal(within(row).queryByText(/Ended/), null);
  });

  it('offers no date changes and no data deletion once deleting has started', async () => {
    serve([project({ phase: 'expunging_raw', ends_at: at(-100), raw_expunge_at: at(-10), access_ends_at: null })]);
    render(<ProjectsTab />);
    const row = /** @type {HTMLElement} */ ((await screen.findByText('alpha')).closest('li'));
    within(row).getByText('Deleting data');
    within(row).getByText(`Ended ${formatDay(at(-100))} · Data being deleted now`);
    await openDetails();
    assert.equal(settingsForm(), null);
    assert.equal(screen.queryByRole('button', { name: 'Delete project data now' }), null);
    assert.equal(screen.queryByRole('button', { name: 'Delete project' }), null);
  });
});

describe("a project's page", () => {
  it('shows its name and dates, then access, tools, alerts and history, and last deleting its data, with no tabs', async () => {
    serve([project()]);
    render(<ProjectsTab />, '/settings/projects/id-alpha');
    await screen.findByRole('region', { name: 'Access grants' });
    screen.getByRole('region', { name: 'alpha' });
    assert.ok(settingsForm());
    assert.deepEqual(parts(), ['Access grants', 'Tools', 'Alerts', 'History', 'Delete project data']);
    assert.equal(screen.queryByRole('tab'), null);
  });

  it('scrolls to the part named in its address', async () => {
    serve([project()]);
    const spy = vi.spyOn(HTMLElement.prototype, 'scrollIntoView');
    render(<ProjectsTab />, '/settings/projects/id-alpha/history');
    await screen.findByRole('region', { name: 'History' });
    await waitFor(() => assert.deepEqual(spy.mock.contexts.map((el) => /** @type {HTMLElement} */ (el).id), ['project-history']));
    spy.mockRestore();
  });
});

describe('the active project', () => {
  it("is made active from a project's page, which says when it already is", async () => {
    serve([project(), project({ name: 'beta' })]);
    render(<ProjectsTab />, '/settings/projects/id-beta');
    await userEvent.click(await screen.findByRole('button', { name: '(Make active project)' }));
    assert.deepEqual(setProjectId.mock.calls, [['id-beta']]);
    me.active = 'id-beta';
    render(<ProjectsTab />, '/settings/projects/id-beta');
    await screen.findByText('(active)');
  });

  it('is not offered for a project the user only sees the details of', async () => {
    me.system = ['projects:ViewAll'];
    serve([project({ name: 'gamma', permissions: [] })]);
    render(<ProjectsTab />, '/settings/projects/id-gamma');
    await screen.findByRole('heading', { name: 'gamma' });
    assert.equal(screen.queryByRole('button', { name: '(Make active project)' }), null);
  });
});

describe('a project\'s details', () => {
  it('shows settings, access, tools and history to those who may see the project', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails();
    assert.deepEqual(parts(), ['Access grants', 'Tools', 'Alerts', 'History', 'Delete project data']);
  });

  it('shows a project without access to those who see every project: its details, read-only, marked', async () => {
    me.system = ['projects:ViewAll'];
    serve([project({ name: 'other', permissions: [], access_ends_at: null }), project()]);
    render(<ProjectsTab />);
    const other = /** @type {HTMLElement} */ ((await screen.findByRole('button', { name: 'Details of other' })).closest('li'));
    assert.equal(within(other).getByText('Details only').title, "You see this project's details, not its data");
    const alpha = /** @type {HTMLElement} */ (screen.getByRole('button', { name: 'Details of alpha' }).closest('li'));
    assert.equal(within(alpha).queryByText('Details only'), null);
    await openDetails('other');
    assert.deepEqual(parts(), ['Access grants', 'Tools', 'Alerts', 'History']);
    assert.equal(screen.queryByRole('button', { name: /Grant access|Edit the grant|Revoke/ }), null);
    assert.equal(settingsForm(), null);
    assert.equal(screen.queryByRole('button', { name: 'Delete project data now' }), null);
  });

  it('shows nothing of a project without access to anyone else', async () => {
    me.system = ['projects:ManageGlobalAccess'];
    serve([project({ name: 'other', permissions: [], access_ends_at: null })]);
    render(<ProjectsTab />);
    await openDetails('other');
    assert.deepEqual(parts(), []);
    screen.getByText('Data kept for');
  });

  it('lists the projects whose data is gone to those who see every project, read-only', async () => {
    me.system = ['projects:ViewAll'];
    serve([project({ name: 'gone', phase: 'raw_expunged', permissions: [], access_ends_at: null })]);
    render(<ProjectsTab />);
    await openDetails('gone');
    const paths = vi.mocked(apiJson).mock.calls.map(([path]) => path);
    assert.ok(paths.includes('/api/projects?include_closed=true'));
    assert.deepEqual(parts(), ['Access grants', 'Tools', 'Alerts', 'History']);
    assert.equal(screen.queryByRole('button', { name: /Grant access|Delete project data now|Save/ }), null);
  });

  it('asks for the projects whose data is gone only for those who see every project', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await screen.findByRole('button', { name: 'Details of alpha' });
    const paths = vi.mocked(apiJson).mock.calls.map(([path]) => path);
    assert.ok(paths.includes('/api/projects') && !paths.includes('/api/projects?include_closed=true'));
  });

  it('opens them on a page of their own, with its address and a way back to the list', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails();
    assert.equal(address(), '/settings/projects/id-alpha');
    assert.equal(screen.queryByRole('dialog'), null);
    screen.getByRole('heading', { name: 'alpha' });
    assert.equal(screen.queryByRole('button', { name: 'Add project' }), null);
    await userEvent.click(screen.getByRole('button', { name: 'All projects' }));
    assert.equal(address(), '/settings/projects');
    await screen.findByRole('button', { name: 'Details of alpha' });
    assert.equal(screen.queryByRole('region', { name: 'Access grants' }), null);
  });

  it('lets someone who manages the dates change them but not delete the data', async () => {
    me.system = [];
    serve([project({ permissions: ['project:View', 'project:ManageDates'] })]);
    render(<ProjectsTab />);
    await openDetails();
    assert.ok(settingsForm());
    assert.equal(screen.queryByRole('button', { name: 'Delete project data now' }), null);
    screen.getByText(/not bring the data's deletion forward/);
  });

  it('lets someone who may delete the data do so without changing the dates', async () => {
    me.system = [];
    serve([project({ permissions: ['project:View', 'project:DeleteData'] })]);
    render(<ProjectsTab />);
    await openDetails();
    screen.getByRole('button', { name: 'Delete project data now' });
    assert.equal(settingsForm(), null);
  });

  it('offers no date changes without the permission for them', async () => {
    me.system = [];
    serve([project({ permissions: ['project:View', 'files:List'] })]);
    render(<ProjectsTab />);
    await openDetails();
    screen.getByText('Data kept for');
    // How long the anonymized records are kept is the same for every project: not shown here
    assert.equal(screen.queryByText(/Anonymized records/), null);
    assert.equal(settingsForm(), null);
    assert.equal(screen.queryByRole('button', { name: 'Delete project data now' }), null);
  });

  it('switches a tool in the project, saying when it is off for the whole deployment', async () => {
    const tools = [
      { name: 'files', title: 'Files', workspace: 'file_triage', enabled: true, enabled_globally: true, sends_data_out: false },
      { name: 'assistants', title: 'AI assistants', workspace: 'file_triage', enabled: false, enabled_globally: false, sends_data_out: true },
    ];
    serve([project()], () => tools, { '/api/projects/id-alpha/tools': tools, '/api/workspaces': CATALOGUE });
    render(<ProjectsTab />);
    await openDetails();
    const assistants = await screen.findByRole('checkbox', { name: /AI assistants/ });
    // A boxed section per workspace, each tool saying what it does
    const section = screen.getByRole('region', { name: 'File Triage' });
    within(section).getByText('1 of 2 on');
    within(section).getByText('Chat about the data.');
    within(section).getByText('Off for the deployment');
    within(section).getByText('Sends data outside Nemesis');
    await userEvent.click(assistants);
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/projects/id-alpha/tools/assistants', method: 'PUT', body: { enabled: true } });
    await waitFor(() => assert.equal(reloadProjects.mock.calls.length, 1));
  });

  it('shows the tools without switches to someone who may not switch them', async () => {
    const tools = [{ name: 'files', title: 'Files', workspace: 'file_triage', enabled: true, enabled_globally: true, sends_data_out: false }];
    serve([project({ permissions: ['project:View'] })], undefined, { '/api/projects/id-alpha/tools': tools, '/api/workspaces': CATALOGUE });
    render(<ProjectsTab />);
    await openDetails();
    // Each tool says whether it is on, with no switch, greyed or not
    const section = await screen.findByRole('region', { name: 'File Triage' });
    await within(section).findByText('Files');
    within(section).getByText('On');
    assert.equal(within(section).queryByRole('checkbox'), null);
  });
});

describe('creating a project', () => {
  it('is not offered without projects:Create', async () => {
    me.system = [];
    serve([]);
    render(<ProjectsTab />);
    await screen.findByText('You have access to no project.');
    assert.equal(screen.queryByRole('button', { name: 'Add project' }), null);
  });

  it('creates a project in a dialog, then opens its page', async () => {
    const list = /** @type {ReturnType<typeof project>[]} */ ([]);
    serve(list, () => {
      list.push(project({ name: 'beta' }));
      return project({ name: 'beta' });
    });
    render(<ProjectsTab />);
    await screen.findByText(/No projects yet/);
    assert.equal(screen.queryByRole('dialog'), null);
    await addProject();
    const dialog = screen.getByRole('dialog');
    within(dialog).getByRole('form', { name: 'New project' });
    fill('Name', 'beta', dialog);
    fill('End date', day(30), dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
    // The form's dialog gives way to the new project's page
    await screen.findByRole('heading', { name: 'beta' });
    assert.equal(screen.queryByRole('dialog'), null);
    assert.equal(address(), '/settings/projects/id-beta');
    screen.getByRole('region', { name: 'Access grants' });
    assert.equal(screen.getByRole('status').textContent, 'Created the project beta.');
  });

  it('closes the dialog on Cancel, creating nothing', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    assert.equal(screen.queryByRole('dialog'), null);
    assert.equal(sent.length, 0);
  });

  it('sends the first Lead and the tools, with the defaults ticked', async () => {
    const workspaces = [{
      name: 'file_triage', title: 'File Triage', tools: [
        { name: 'files', title: 'Files', description: 'Submitted files', default_in_project: true, sends_data_out: false, enabled: true },
        { name: 'assistants', title: 'AI assistants', description: 'The chatbot', default_in_project: false, sends_data_out: true, enabled: true },
      ],
    }];
    const people = [{ id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', roles: ['Operator'], disabled: false }];
    serve([], undefined, { '/api/workspaces': workspaces, '/api/people': people });
    render(<ProjectsTab />);
    await addProject();
    const files = /** @type {HTMLInputElement} */ (await screen.findByRole('checkbox', { name: /^Files/ }));
    assert.equal(files.checked, true);
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByRole('checkbox', { name: /AI assistants/ })).checked, false);
    screen.getByText('Sends data outside Nemesis');
    screen.getByText('Submitted files.');
    fill('Name', 'beta');
    fill('End date', day(30));
    await screen.findByRole('option', { name: 'Lee (lee)' });
    fill('First Lead (optional)', 'u1');
    await userEvent.click(files);
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.equal(sent[0].body.lead, 'u1');
    assert.deepEqual(sent[0].body.tools, { alerts: false, files: false, assistants: false });
  });

  it('starts on "No alerts", first in the list, in step with the Alert notifications box in the tools', async () => {
    const workspaces = [{
      name: 'outbound', title: 'External integrations', tools: [
        { name: 'alerts', title: 'Alert notifications', description: 'Send alerts', default_in_project: false, sends_data_out: true, enabled: true },
      ],
    }];
    serve([], undefined, { '/api/workspaces': workspaces, '/api/projects/alert-destination-options': [{ provider: 'discord', label: 'Discord', servers: [], modes: [] }] });
    render(<ProjectsTab />);
    await addProject();
    const box = /** @type {HTMLInputElement} */ (await screen.findByRole('checkbox', { name: /Alert notifications/ }));
    const where = /** @type {HTMLSelectElement} */ (screen.getByLabelText('Send finding alerts to'));
    assert.deepEqual([...where.options].map((o) => o.text), ['No alerts', "The deployment's alert destination", 'Discord']);
    assert.equal(where.options[where.selectedIndex].text, 'No alerts');
    assert.equal(box.checked, false);
    fireEvent.change(where, { target: { value: '' } });
    assert.equal(box.checked, true);
    fireEvent.change(where, { target: { value: where.options[0].value } });
    assert.equal(box.checked, false);
    await userEvent.click(box);
    assert.equal(where.options[where.selectedIndex].text, "The deployment's alert destination");
    await userEvent.click(box);
    assert.equal(where.options[where.selectedIndex].text, 'No alerts');
    fill('Name', 'beta');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body.tools, { alerts: false });
    assert.equal(sent[0].body.alert_destination, undefined);
  });

  it('sends an alert destination when one is chosen, and none otherwise', async () => {
    const discord = {
      provider: 'discord', label: 'Discord', servers: [], modes: [{ mode: 'webhook', label: 'Webhook', fields: [
        { name: 'webhook_id', label: 'Webhook ID', secret: false, required: true },
        { name: 'token', label: 'Token', secret: true, required: true },
      ] }],
    };
    serve([], undefined, { '/api/projects/alert-destination-options': [discord] });
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.equal(sent[0].body.alert_destination, undefined);

    serve([], undefined, { '/api/projects/alert-destination-options': [discord] });
    await addProject();
    fill('Name', 'gamma');
    fill('Send finding alerts to', 'discord', /** @type {HTMLElement} */ (over()));
    fill('Webhook ID', '1234');
    fill('Token', 'secret');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body.alert_destination, {
      provider: 'discord', mode: 'webhook', server: null, fields: { webhook_id: '1234', token: 'secret' },
    });
  });

  it('offers the first Lead from /people to a creator who manages no project and no accounts', async () => {
    me.managesMembers = false;
    const people = [{ id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', roles: ['Operator'], disabled: false }];
    serve([], undefined, { '/api/people': people });
    render(<ProjectsTab />);
    await addProject();
    await screen.findByText(/No projects yet/);
    await screen.findByRole('option', { name: 'Lee (lee)' });
    const paths = vi.mocked(apiJson).mock.calls.map(([path]) => path);
    assert.ok(!paths.includes('/api/users'));
  });

  it('leaves the user out of the first Lead choices: the server refuses naming oneself', async () => {
    const people = [
      { id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', roles: ['Operator'], disabled: false },
      { id: 'u-me', username: 'me', display_name: 'Me', kind: 'user', roles: ['Project manager'], disabled: false },
    ];
    serve([], undefined, { '/api/people': people });
    render(<ProjectsTab />);
    await addProject();
    await screen.findByRole('option', { name: 'Lee (lee)' });
    assert.equal(screen.queryByRole('option', { name: 'Me (me)' }), null);
  });

  it('says the project was created, and who must give access when the creator has none', async () => {
    serve([], () => project({ name: 'beta', permissions: [] }));
    render(<ProjectsTab />);
    await addProject();
    await screen.findByText(/No projects yet/);
    fill('Name', 'beta');
    fill('End date', day(30));
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    const notice = await screen.findByRole('status');
    assert.match(notice.textContent ?? '', /^Created the project beta\. Creating a project gives you no access to it.*An Admin, or someone with access to it, must give its members access\.$/);
  });

  it('tells a creator who sees every project that creating it gave them no access to its data', async () => {
    me.system = ['projects:Create', 'projects:ViewAll'];
    serve([], () => project({ name: 'beta', permissions: [] }));
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    const notice = await screen.findByRole('status');
    assert.equal(notice.textContent, 'Created the project beta. Creating a project gives you no access to its data. An Admin, or someone who manages its members, must give them access.');
  });

  it('just says the project was created when the creator has access to it', async () => {
    serve([], () => project({ name: 'beta', permissions: ['project:View'] }));
    render(<ProjectsTab />);
    await addProject();
    await screen.findByText(/No projects yet/);
    fill('Name', 'beta');
    fill('End date', day(30));
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    assert.equal((await screen.findByRole('status')).textContent, 'Created the project beta.');
  });

  it('sends the start and the end of the chosen days, and keeps the data 90 days unless told otherwise', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    await screen.findByText(/No projects yet/);
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText(RAW)).value, '90');
    // How long the anonymized records are kept is the deployment's setting, not asked here
    assert.equal(screen.queryByLabelText(/anonymized/), null);
    // Today, unless another day is chosen
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Start date')).value, day(0));
    fill('Start date', day(3));
    fill('Name', ' beta ');
    fill('Description', 'Second');
    fill('End date', day(30));
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], {
      path: '/api/projects',
      method: 'POST',
      body: {
        name: 'beta', description: 'Second', starts_at: startOfDay(day(3)), ends_at: endOfDay(day(30)),
        raw_retention_days: 90, lead: undefined, tools: { alerts: false }, alert_destination: undefined,
      },
    });
    assert.deepEqual(Object.keys(JSON.parse(JSON.stringify(sent[0].body))), ['name', 'description', 'starts_at', 'ends_at', 'raw_retention_days', 'tools']);
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
    assert.equal(reloadProjects.mock.calls.length, 1);
  });

  it('sends the retention period that was filled in', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    fill('End date', day(30));
    fill(RAW, '30');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.equal(sent[0].body.raw_retention_days, 30);
    assert.equal('retained_retention_days' in sent[0].body, false);
  });

  it('leaves the retention to the server when the field is emptied', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    fill(RAW, '');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.equal(sent[0].body.raw_retention_days, undefined);
  });

  it('ends a new project a month after its start unless another end is chosen', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    const end = () => /** @type {HTMLInputElement} */ (screen.getByLabelText('End date')).value;
    assert.equal(end(), monthAfter(day(0)));
    fill('Start date', '2027-01-31');
    assert.equal(end(), '2027-02-28');
    fill('End date', '2027-06-01');
    assert.equal(end(), '2027-06-01');
    // A start being typed (not a whole day yet) leaves the end alone
    fill('Start date', '');
    assert.equal(end(), '2027-06-01');
  });

  it('marks the fields that must be filled in', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    const dialog = screen.getByRole('dialog');
    within(dialog).getByText('Required');
    for (const label of ['Name', 'Start date', 'End date']) {
      const field = /** @type {HTMLInputElement} */ (within(dialog).getByLabelText(label));
      assert.equal(field.required, true, label);
      assert.match(dialog.querySelector(`label[for="${field.id}"]`)?.className ?? '', /after:content-\['\*'\]/, label);
    }
    for (const label of ['Description', RAW]) {
      const field = /** @type {HTMLInputElement} */ (within(dialog).getByLabelText(label));
      assert.doesNotMatch(dialog.querySelector(`label[for="${field.id}"]`)?.className ?? '', /after:content/, label);
    }
  });

  it('opens the date picker from anywhere in a date field', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    const field = /** @type {HTMLInputElement} */ (screen.getByLabelText('End date'));
    const showPicker = vi.fn();
    field.showPicker = showPicker;
    await userEvent.click(field);
    assert.equal(showPicker.mock.calls.length, 1);
  });

  it('refuses a project without an end date', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    fill('End date', '');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    const alert = await screen.findByRole('alert');
    assert.equal(alert.textContent, 'Choose an end date.');
    // Beside the buttons, which stay in view, rather than at the end of the form
    assert.ok(screen.getByRole('button', { name: 'Create' }).closest('.sticky')?.contains(alert));
    assert.equal(sent.length, 0);
  });

  it('refuses a missing start date, and an end date before the start', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    fill('End date', day(30));
    fill('Start date', '');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    assert.equal((await screen.findByRole('alert')).textContent, 'Choose a start date.');
    fill('Start date', day(40));
    fill('End date', day(30));
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await screen.findByText("The end date can't be before the start date.");
    assert.equal(sent.length, 0);
  });

  it('refuses an end date in the past', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    fill('End date', day(-1));
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    assert.equal((await screen.findByRole('alert')).textContent, 'The end date must be in the future.');
    assert.equal(sent.length, 0);
  });

  it('refuses a retention period that is not whole days', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    fill('End date', day(30));
    fill(RAW, '1.5');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    assert.equal((await screen.findByRole('alert')).textContent, 'Enter how long to keep the data as a whole number of days.');
    assert.equal(sent.length, 0);
  });

  it("shows the server's refusal", async () => {
    serve([], () => {
      throw refusal(409, 'A project named beta already exists');
    });
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    fill('End date', day(30));
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await screen.findByText("Couldn't create the project. A project named beta already exists.");
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Name')).value, 'beta');
  });
});

describe('changing the dates', () => {
  /** The project's page, at its always-open settings form */
  const open = async () => {
    render(<ProjectsTab />);
    await openDetails();
    const form = /** @type {HTMLElement} */ (settingsForm());
    await userEvent.click(within(form).getByRole('button', { name: 'Edit' }));
    return form;
  };
  /** @param {HTMLElement} form */
  const save = (form) => userEvent.click(within(form).getByRole('button', { name: 'Save' }));

  it('saves only what changed, without asking, while the data stays', async () => {
    serve([project()]);
    const form = await open();
    assert.equal(/** @type {HTMLInputElement} */ (within(form).getByLabelText('End date')).value, day(30));
    fill('End date', day(60), form);
    fill(RAW, '30', form);
    await save(form);

    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], {
      path: '/api/projects/id-alpha',
      method: 'PATCH',
      body: { ends_at: endOfDay(day(60)), raw_retention_days: 30 },
    });
    assert.equal(over(), null);
    await waitFor(() => assert.equal(reloadProjects.mock.calls.length, 1));
  });

  it('changes the description', async () => {
    serve([project()]);
    const form = await open();
    assert.equal(/** @type {HTMLInputElement} */ (within(form).getByLabelText('Description')).value, 'First');
    fill('Description', ' Client network ', form);
    await save(form);
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { description: 'Client network' });
  });

  it("refuses, without project:DeleteData, dates that delete the data sooner, and saves later ones", async () => {
    me.system = [];
    serve([project({ permissions: ['project:View', 'project:ManageDates'] })]);
    const form = await open();
    fill('End date', day(20), form);
    await save(form);
    within(form).getByText(/These dates delete the project's data sooner, which needs project:DeleteData/);
    fill('End date', day(30), form);
    fill(RAW, '10', form);
    await save(form);
    within(form).getByText(/delete the project's data sooner/);
    // Not even through the confirmation for dates already past
    fill('End date', day(-2), form);
    fill(RAW, '0', form);
    await save(form);
    assert.equal(over(), null);
    assert.equal(sent.length, 0);
    fill('End date', day(40), form);
    fill(RAW, '', form);
    fill(RAW, String(project().raw_retention_days), form);
    await save(form);
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { ends_at: endOfDay(day(40)) });
  });

  it('is locked until Edit, then saved once something changed or put back with Cancel', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails();
    const form = /** @type {HTMLElement} */ (settingsForm());
    const end = /** @type {HTMLInputElement} */ (within(form).getByLabelText('End date'));
    assert.equal(end.disabled, true);
    assert.equal(within(form).queryByRole('button', { name: 'Save' }), null);
    await userEvent.click(within(form).getByRole('button', { name: 'Edit' }));
    assert.equal(end.disabled, false);
    const saveButton = /** @type {HTMLButtonElement} */ (within(form).getByRole('button', { name: 'Save' }));
    assert.equal(saveButton.disabled, true);
    fill('End date', day(60), form);
    assert.equal(saveButton.disabled, false);
    await userEvent.click(within(form).getByRole('button', { name: 'Cancel' }));
    assert.equal(end.value, day(30));
    assert.equal(end.disabled, true);
    assert.equal(sent.length, 0);
  });

  it('moves the start date, sending the start of the chosen day, and leaves the end where it is', async () => {
    serve([project()]);
    const form = await open();
    assert.equal(/** @type {HTMLInputElement} */ (within(form).getByLabelText('Start date')).value, day(-10));
    fill('Start date', day(5), form);
    assert.equal(/** @type {HTMLInputElement} */ (within(form).getByLabelText('End date')).value, day(30));
    await save(form);

    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { starts_at: startOfDay(day(5)) });
  });

  it('refuses a missing start date, and an end date before the start', async () => {
    serve([project()]);
    const form = await open();
    fill('Start date', '', form);
    await save(form);
    within(form).getByText('Choose a start date.');
    fill('Start date', day(40), form);
    await save(form);
    within(form).getByText("The end date can't be before the start date.");
    fill('End date', day(40), form);
    await save(form);
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { starts_at: startOfDay(day(40)), ends_at: endOfDay(day(40)) });
  });

  it('asks for the project name before saving dates that delete the data now', async () => {
    serve([project()]);
    const form = await open();
    fill('End date', day(-2), form);
    fill(RAW, '1', form);
    await save(form);

    const dialog = /** @type {HTMLElement} */ (over());
    within(dialog).getByText(/Saving deletes it now/);
    assert.equal(sent.length, 0);
    const confirm = /** @type {HTMLButtonElement} */ (within(dialog).getByRole('button', { name: 'Save and delete data' }));
    assert.equal(confirm.disabled, true);
    await userEvent.type(within(dialog).getByLabelText(/to confirm/), 'alph');
    assert.equal(confirm.disabled, true);
    await userEvent.type(within(dialog).getByLabelText(/to confirm/), 'a');
    await userEvent.click(confirm);

    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { ends_at: endOfDay(day(-2)), raw_retention_days: 1, confirm_name: 'alpha' });
    await waitFor(() => assert.equal(over(), null));
  });

  it('goes back to the dates, saving nothing, when the confirmation is cancelled', async () => {
    serve([project()]);
    const form = await open();
    fill('End date', day(-2), form);
    fill(RAW, '0', form);
    await save(form);
    await userEvent.click(within(/** @type {HTMLElement} */ (over())).getByRole('button', { name: 'Cancel' }));
    assert.equal(over(), null);
    assert.equal(/** @type {HTMLInputElement} */ (within(form).getByLabelText('End date')).value, day(-2));
    assert.equal(sent.length, 0);
  });

  it('refuses a missing end date and bad retention periods', async () => {
    serve([project()]);
    const form = await open();
    fill('End date', '', form);
    await save(form);
    within(form).getByText('Choose an end date.');
    fill('End date', day(30), form);
    fill(RAW, '', form);
    await save(form);
    within(form).getByText('Enter how long to keep the data as a whole number of days.');
    fill(RAW, '500', form);
    await save(form);
    within(form).getByText("The data can't be kept for more than 365 days, the time its anonymized records are kept.");
    assert.equal(sent.length, 0);
  });

  it("shows the server's 409 and keeps what was typed", async () => {
    serve([project()], () => {
      throw refusal(409, "The project's data is being deleted; its dates can no longer change");
    });
    const form = await open();
    fill(RAW, '30', form);
    await save(form);
    await within(form).findByText("Couldn't save alpha. The project's data is being deleted; its dates can no longer change.");
    assert.equal(/** @type {HTMLInputElement} */ (within(form).getByLabelText(RAW)).value, '30');
    assert.equal(sent.length, 1);
  });
});

describe('renaming', () => {
  const open = async () => {
    render(<ProjectsTab />);
    await openDetails();
    const form = /** @type {HTMLElement} */ (settingsForm());
    await userEvent.click(within(form).getByRole('button', { name: 'Edit' }));
    return form;
  };
  /** @param {HTMLElement} form */
  const save = (form) => userEvent.click(within(form).getByRole('button', { name: 'Save' }));

  it('sends the new name alone, to the project by its id', async () => {
    serve([project()]);
    const form = await open();
    assert.equal(/** @type {HTMLInputElement} */ (within(form).getByLabelText('Name')).value, 'alpha');
    fill('Name', ' alpha-2 ', form);
    await save(form);
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/projects/id-alpha', method: 'PATCH', body: { name: 'alpha-2' } });
    // The project picker elsewhere shows the new name too
    await waitFor(() => assert.equal(reloadProjects.mock.calls.length, 1));
  });

  it('renames and moves the dates in one request', async () => {
    serve([project()]);
    const form = await open();
    fill('Name', 'alpha-2', form);
    fill('End date', day(60), form);
    await save(form);
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { name: 'alpha-2', ends_at: endOfDay(day(60)) });
  });

  it('confirms with the current name when the new dates delete the data now', async () => {
    serve([project()]);
    const form = await open();
    fill('Name', 'alpha-2', form);
    fill('End date', day(-2), form);
    fill(RAW, '1', form);
    await save(form);
    await userEvent.type(within(/** @type {HTMLElement} */ (over())).getByLabelText(/to confirm/), 'alpha{Enter}');
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { name: 'alpha-2', ends_at: endOfDay(day(-2)), raw_retention_days: 1, confirm_name: 'alpha' });
  });

  it('refuses an empty name and one with a slash', async () => {
    serve([project()]);
    const form = await open();
    fill('Name', '  ', form);
    await save(form);
    within(form).getByText('Enter a name.');
    fill('Name', 'a/b', form);
    await save(form);
    within(form).getByText("A project name can't contain a slash (/).");
    assert.equal(sent.length, 0);
  });

  it("shows the server's 409 when another project has the name, and keeps the name typed", async () => {
    serve([project()], () => {
      throw refusal(409, 'A project named beta already exists');
    });
    const form = await open();
    fill('Name', 'beta', form);
    await save(form);
    await within(form).findByText("Couldn't save alpha. A project named beta already exists.");
    assert.equal(/** @type {HTMLInputElement} */ (within(form).getByLabelText('Name')).value, 'beta');
  });
});

describe('deleting the data now', () => {
  it('needs the project name, then asks the server to delete', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails();
    await userEvent.click(await screen.findByRole('button', { name: 'Delete project data now' }));
    const dialog = /** @type {HTMLElement} */ (over());
    const confirm = /** @type {HTMLButtonElement} */ (within(dialog).getByRole('button', { name: 'Delete data now' }));
    await userEvent.type(within(dialog).getByLabelText(/to confirm/), 'Alpha');
    assert.equal(confirm.disabled, true);
    assert.equal(sent.length, 0);
    await userEvent.clear(within(dialog).getByLabelText(/to confirm/));
    await userEvent.type(within(dialog).getByLabelText(/to confirm/), 'alpha{Enter}');

    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/projects/id-alpha/expunge', method: 'POST', body: { confirm_name: 'alpha' } });
    await waitFor(() => assert.equal(over(), null));
  });

  it('sends nothing when cancelled', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails();
    await userEvent.click(await screen.findByRole('button', { name: 'Delete project data now' }));
    await userEvent.click(within(/** @type {HTMLElement} */ (over())).getByRole('button', { name: 'Cancel' }));
    assert.equal(over(), null);
    assert.equal(sent.length, 0);
  });

  it("shows the server's refusal in the dialog", async () => {
    serve([project()], () => {
      throw refusal(409, "The project's data is already being deleted");
    });
    render(<ProjectsTab />);
    await openDetails();
    await userEvent.click(await screen.findByRole('button', { name: 'Delete project data now' }));
    const dialog = /** @type {HTMLElement} */ (over());
    await userEvent.type(within(dialog).getByLabelText(/to confirm/), 'alpha{Enter}');
    await within(dialog).findByText("Couldn't delete the data in alpha. The project's data is already being deleted.");
  });
});
