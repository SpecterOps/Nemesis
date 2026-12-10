// @vitest-environment jsdom
// The Projects page against a stubbed API: creating a project with an end date, its first Lead and its tools; a
// project's details by what the user may do there; changing its dates, deleting its data.
import assert from 'node:assert/strict';
import { fireEvent, render as renderBare, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import { endOfDay, formatDay, toDateInput } from '@/utils/projectLifecycle';
import { startOfDay } from './access';
import ProjectsTab from './ProjectsTab';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const reloadProjects = vi.hoisted(() => vi.fn(async () => {}));
// The user's system permissions, and their projects as /auth/me lists them (for the people a Lead is chosen from)
const me = vi.hoisted(() => ({ system: /** @type {string[]} */ ([]), managesMembers: true }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    reloadProjects,
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
    projects: [{ name: 'alpha', permissions: me.managesMembers ? ['project:ManageMembers'] : [] }],
  }),
}));

/** What a Lead holds in a project (project permissions; the tools' do not matter here) */
const LEAD = ['project:View', 'project:ManageMembers', 'project:ManageTools', 'project:ManageLifecycle', 'files:List'];

const DAY = 24 * 60 * 60 * 1000;
/** @param {number} days from now */
const at = (days) => new Date(Date.now() + days * DAY).toISOString();
/** @param {number} days from now, as a date input's value */
const day = (days) => toDateInput(at(days));

/** @param {Record<string, unknown>} overrides */
const project = (overrides = {}) => ({
  name: 'alpha',
  id: '11111111-1111-1111-1111-111111111111',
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
    if (method === 'GET') return path === '/api/projects' ? projects : (/** @type {Record<string, unknown>} */ (gets))[path] ?? [];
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

/** Open a project's details, on the tab named. @param {string} tab @param {string} [name] */
const openDetails = async (tab, name = 'alpha') => {
  await userEvent.click(await screen.findByRole('button', { name: `Details of ${name}` }));
  if (tab !== 'Access') await userEvent.click(screen.getByRole('tab', { name: tab }));
};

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
  renderBare(<MemoryRouter initialEntries={[entry]}>{ui}<Address /></MemoryRouter>);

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
  vi.mocked(apiJson).mockReset();
  reloadProjects.mockClear();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('the list', () => {
  it('opens the project named in ?open', async () => {
    serve([project()]);
    render(<ProjectsTab />, '/settings/projects?open=alpha');
    await screen.findByRole('tab', { name: 'Access' });
    screen.getByRole('heading', { name: 'alpha' });
    // The project's page stands in place of the list
    assert.equal(screen.queryByRole('button', { name: 'Details of alpha' }), null);
  });

  it('says so when the project named in ?open is not among the projects', async () => {
    serve([project()]);
    render(<ProjectsTab />, '/settings/projects?open=gone');
    await screen.findByText('There is no project named gone, or you have no access to it.');
    screen.getByRole('button', { name: 'Details of alpha' });
  });

  it('shows each project with its phase, end date and the date its data is deleted', async () => {
    serve([project(), project({ name: 'old', phase: 'retention', ends_at: at(-5), raw_expunge_at: at(85) })]);
    render(<ProjectsTab />);
    const alpha = /** @type {HTMLElement} */ ((await screen.findByText('alpha')).closest('li'));
    within(alpha).getByText('Active');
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
    await openDetails('Settings');
    assert.equal(within(row).queryByRole('button', { name: 'Edit dates' }), null);
    assert.equal(within(row).queryByRole('button', { name: 'Delete project data now' }), null);
    assert.equal(within(row).queryByRole('button', { name: 'Delete project' }), null);
  });
});

describe('a project\'s details', () => {
  it('shows access, tools, settings and history to those who may see the project', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails('Access');
    assert.deepEqual(screen.getAllByRole('tab').map((t) => t.textContent), ['Access', 'Tools', 'Settings', 'History']);
  });

  it('opens them on a page of their own, with its address and a way back to the list', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails('Access');
    assert.equal(address(), '/settings/projects?open=alpha');
    assert.equal(screen.queryByRole('dialog'), null);
    screen.getByRole('heading', { name: 'alpha' });
    assert.equal(screen.queryByRole('button', { name: 'Add project' }), null);
    await userEvent.click(screen.getByRole('button', { name: 'All projects' }));
    assert.equal(address(), '/settings/projects');
    await screen.findByRole('button', { name: 'Details of alpha' });
    assert.equal(screen.queryByRole('tab', { name: 'Access' }), null);
  });

  it('offers no date changes without the permission for them', async () => {
    me.system = [];
    serve([project({ permissions: ['project:View', 'files:List'] })]);
    render(<ProjectsTab />);
    await openDetails('Settings');
    screen.getByText('Data kept for');
    assert.equal(screen.queryByRole('button', { name: 'Edit dates' }), null);
    assert.equal(screen.queryByRole('button', { name: 'Delete project data now' }), null);
  });

  it('switches a tool in the project, saying when it is off for the whole deployment', async () => {
    const tools = [
      { name: 'files', title: 'Files', workspace: 'file_triage', enabled: true, enabled_globally: true, sends_data_out: false },
      { name: 'assistants', title: 'AI assistants', workspace: 'file_triage', enabled: false, enabled_globally: false, sends_data_out: true },
    ];
    serve([project()], () => tools, { '/api/projects/alpha/tools': tools, '/api/workspaces': CATALOGUE });
    render(<ProjectsTab />);
    await openDetails('Tools');
    const assistants = await screen.findByRole('checkbox', { name: /AI assistants/ });
    // A boxed section per workspace, each tool saying what it does
    const section = screen.getByRole('region', { name: 'File Triage' });
    within(section).getByText('1 of 2 on');
    within(section).getByText('Chat about the data.');
    within(section).getByText('Off for the deployment');
    within(section).getByText('Sends data outside Nemesis');
    await userEvent.click(assistants);
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/projects/alpha/tools/assistants', method: 'PUT', body: { enabled: true } });
    await waitFor(() => assert.equal(reloadProjects.mock.calls.length, 1));
  });

  it('shows the tools without switches to someone who may not switch them', async () => {
    const tools = [{ name: 'files', title: 'Files', workspace: 'file_triage', enabled: true, enabled_globally: true, sends_data_out: false }];
    serve([project({ permissions: ['project:View'] })], undefined, { '/api/projects/alpha/tools': tools, '/api/workspaces': CATALOGUE });
    render(<ProjectsTab />);
    await openDetails('Tools');
    assert.equal(/** @type {HTMLInputElement} */ (await screen.findByRole('checkbox', { name: /Files/ })).disabled, true);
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
    assert.equal(address(), '/settings/projects?open=beta');
    screen.getByRole('tab', { name: 'Access' });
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
    const people = [{ id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', role: 'Member', disabled: false }];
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
    assert.deepEqual(sent[0].body.tools, { files: false, assistants: false });
  });

  it('offers the first Lead from /people to a creator who manages no project and no accounts', async () => {
    me.managesMembers = false;
    const people = [{ id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', role: 'Member', disabled: false }];
    serve([], undefined, { '/api/people': people });
    render(<ProjectsTab />);
    await addProject();
    await screen.findByText(/No projects yet/);
    await screen.findByRole('option', { name: 'Lee (lee)' });
    const paths = vi.mocked(apiJson).mock.calls.map(([path]) => path);
    assert.ok(!paths.includes('/api/users'));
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

  it('sends the start and the end of the chosen days and leaves the retention periods to the server', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    await screen.findByText(/No projects yet/);
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText(RAW)).placeholder, '90');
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
        raw_retention_days: undefined, lead: undefined, tools: undefined,
      },
    });
    assert.deepEqual(Object.keys(JSON.parse(JSON.stringify(sent[0].body))), ['name', 'description', 'starts_at', 'ends_at']);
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

  it('refuses a project without an end date', async () => {
    serve([]);
    render(<ProjectsTab />);
    await addProject();
    fill('Name', 'beta');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    assert.equal((await screen.findByRole('alert')).textContent, 'Choose an end date.');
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
  const open = async () => {
    render(<ProjectsTab />);
    await openDetails('Settings');
    await userEvent.click(await screen.findByRole('button', { name: 'Edit dates' }));
    return /** @type {HTMLElement} */ (over());
  };

  it('saves only what changed, without asking, while the data stays', async () => {
    serve([project()]);
    const dialog = await open();
    assert.equal(/** @type {HTMLInputElement} */ (within(dialog).getByLabelText('End date')).value, day(30));
    fill('End date', day(60), dialog);
    fill(RAW, '30', dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));

    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], {
      path: '/api/projects/alpha',
      method: 'PATCH',
      body: { ends_at: endOfDay(day(60)), raw_retention_days: 30 },
    });
    await waitFor(() => assert.equal(over(), null));
    assert.equal(reloadProjects.mock.calls.length, 1);
  });

  it('sends nothing when nothing changed', async () => {
    serve([project()]);
    const dialog = await open();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.equal(over(), null));
    assert.equal(sent.length, 0);
  });

  it('asks for the project name before saving dates that delete the data now', async () => {
    serve([project()]);
    const dialog = await open();
    fill('End date', day(-2), dialog);
    fill(RAW, '1', dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));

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
    const dialog = await open();
    fill('End date', day(-2), dialog);
    fill(RAW, '0', dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    assert.equal(/** @type {HTMLInputElement} */ (within(dialog).getByLabelText('End date')).value, day(-2));
    assert.equal(sent.length, 0);
  });

  it('refuses a missing end date and bad retention periods', async () => {
    serve([project()]);
    const dialog = await open();
    fill('End date', '', dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    within(dialog).getByText('Choose an end date.');
    fill('End date', day(30), dialog);
    fill(RAW, '', dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    within(dialog).getByText('Enter how long to keep the data as a whole number of days.');
    fill(RAW, '500', dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    within(dialog).getByText("The data can't be kept for more than 365 days, the time its anonymized records are kept.");
    assert.equal(sent.length, 0);
  });

  it("shows the server's 409 and keeps the dialog open", async () => {
    serve([project()], () => {
      throw refusal(409, "The project's data is being deleted; its dates can no longer change");
    });
    const dialog = await open();
    fill(RAW, '30', dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await within(dialog).findByText("Couldn't save alpha. The project's data is being deleted; its dates can no longer change.");
    assert.equal(sent.length, 1);
  });
});

describe('deleting the data now', () => {
  it('needs the project name, then asks the server to delete', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails('Settings');
    await userEvent.click(await screen.findByRole('button', { name: 'Delete project data now' }));
    const dialog = /** @type {HTMLElement} */ (over());
    const confirm = /** @type {HTMLButtonElement} */ (within(dialog).getByRole('button', { name: 'Delete data now' }));
    await userEvent.type(within(dialog).getByLabelText(/to confirm/), 'Alpha');
    assert.equal(confirm.disabled, true);
    assert.equal(sent.length, 0);
    await userEvent.clear(within(dialog).getByLabelText(/to confirm/));
    await userEvent.type(within(dialog).getByLabelText(/to confirm/), 'alpha{Enter}');

    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/projects/alpha/expunge', method: 'POST', body: { confirm_name: 'alpha' } });
    await waitFor(() => assert.equal(over(), null));
  });

  it('sends nothing when cancelled', async () => {
    serve([project()]);
    render(<ProjectsTab />);
    await openDetails('Settings');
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
    await openDetails('Settings');
    await userEvent.click(await screen.findByRole('button', { name: 'Delete project data now' }));
    const dialog = /** @type {HTMLElement} */ (over());
    await userEvent.type(within(dialog).getByLabelText(/to confirm/), 'alpha{Enter}');
    await within(dialog).findByText("Couldn't delete the data in alpha. The project's data is already being deleted.");
  });
});
