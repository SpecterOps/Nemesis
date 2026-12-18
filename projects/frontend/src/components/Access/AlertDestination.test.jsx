// @vitest-environment jsdom
// Where a project's finding alerts go (a write-only destination of its own) and which findings alert, set with
// project:ManageTools.
import assert from 'node:assert/strict';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';

import AlertDestination, { ALERT_OPTIONS } from './AlertDestination';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const features = vi.hoisted(() => ({ llm: false, monitoring: false }));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [features, true] }));

const FILTERS = {
  minimum_severity: 4, category_included: ['credential', 'pii'], category_excluded: [],
  file_path_included_regex: ['^/etc/'], file_path_excluded_regex: [], llm_triage_values_to_alert: ['true_positive'],
};

const DISCORD = {
  provider: 'discord', label: 'Discord', servers: [], modes: [{
    mode: 'webhook', label: 'Webhook', fields: [
      { name: 'webhook_id', label: 'Webhook ID', secret: false, required: true },
      { name: 'token', label: 'Token', secret: true, required: true },
    ],
  }],
};
const MATRIX = {
  provider: 'matrix', label: 'Matrix', servers: ['work'], modes: [
    { mode: 'token', label: 'Access token', fields: [{ name: 'token', label: 'Access token', secret: true, required: true }] },
    { mode: 'password', label: 'Username and password', fields: [] },
  ],
};
const PUSHOVER = {
  provider: 'pushover', label: 'Pushover', servers: [], modes: [{
    mode: 'application', label: 'Application', help: 'Send through your own application.', example: '', fields: [
      { name: 'user_key', label: 'User or group key', secret: true, required: true, example: '' },
      { name: 'device', label: 'Device', secret: false, required: false, example: 'work-phone', help: 'One device to alert, like `work-phone`.' },
    ],
  }],
};

/** @param {Record<string, unknown>} [overrides] */
const project = (overrides = {}) => ({ id: 'id-alpha', name: 'alpha', phase: 'active', alert_destination_configured: false, ...overrides });

/** @type {{ path: string, method: string, body: unknown }[]} */
let sent;
beforeEach(() => {
  sent = [];
  features.llm = false;
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string, body?: unknown }} */ { method = 'GET', body } = {}) => {
    if (method === 'GET') return path === ALERT_OPTIONS ? [DISCORD, MATRIX] : path.endsWith('/alert-filters') ? FILTERS : [];
    sent.push({ path, method, body });
    return String(path).endsWith('/alert-filters') ? body : {};
  });
});

/**
 * The card for a project with OVERRIDES, its alerts ALERTSON.
 * @param {Record<string, unknown>} [overrides] @param {{ manage?: boolean, alertsOn?: boolean }} [opts]
 */
const show = (overrides, { manage = true, alertsOn = true } = {}) => {
  const onChanged = vi.fn(async () => {});
  const setAlertsOn = vi.fn(async () => true);
  render(
    <AlertDestination
      project={/** @type {any} */ (project(overrides))} manage={manage} onChanged={onChanged}
      alertsOn={alertsOn} setAlertsOn={setAlertsOn}
    />,
  );
  return { onChanged, setAlertsOn };
};

const choose = async (/** @type {string} */ value) =>
  fireEvent.change(await screen.findByLabelText('Send finding alerts to'), { target: { value } });
const chosen = () => {
  const select = /** @type {HTMLSelectElement} */ (screen.getByLabelText('Send finding alerts to'));
  return select.options[select.selectedIndex].text;
};
const saveButton = () => /** @type {HTMLButtonElement} */ (
  within(screen.getByRole('form', { name: 'Alert destination' })).getByRole('button', { name: 'Save' })
);

describe("a project's alerts", () => {
  it('say above the fields what to enter, mark those that may be left empty and show what a value looks like', async () => {
    vi.mocked(apiJson).mockImplementation(async (path) => (path === ALERT_OPTIONS ? [PUSHOVER] : String(path).endsWith('/alert-filters') ? FILTERS : []));
    show();
    await choose('pushover');
    const device = /** @type {HTMLInputElement} */ (screen.getByLabelText('Device (optional)'));
    assert.equal(device.required, false);
    assert.equal(device.placeholder, 'work-phone');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('User or group key')).required, true);
    const note = screen.getByRole('note');
    assert.ok(note.compareDocumentPosition(device) & Node.DOCUMENT_POSITION_FOLLOWING);
    assert.match(note.textContent ?? '', /^Send through your own application\.Device: One device to alert, like work-phone\.$/);
    assert.deepEqual([...note.querySelectorAll('code')].map((code) => code.textContent), ['work-phone']);
  });

  it('start at what is saved, and are saved only once another choice is made', async () => {
    show();
    await screen.findByLabelText('Send finding alerts to');
    assert.equal(chosen(), "The deployment's alert destination");
    assert.equal(saveButton().disabled, true);
    const select = /** @type {HTMLSelectElement} */ (screen.getByLabelText('Send finding alerts to'));
    assert.deepEqual([...select.options].map((o) => o.text), ['No alerts', "The deployment's alert destination", 'Discord', 'Matrix']);
    await choose('discord');
    assert.equal(saveButton().disabled, false);
  });

  it('go to a destination saved from the provider\'s fields, a secret typed as a password', async () => {
    const { onChanged, setAlertsOn } = show();
    await choose('discord');
    fireEvent.change(screen.getByLabelText('Webhook ID'), { target: { value: '1234' } });
    const token = /** @type {HTMLInputElement} */ (screen.getByLabelText('Token'));
    assert.equal(token.type, 'password');
    fireEvent.change(token, { target: { value: 'secret' } });
    fireEvent.click(saveButton());
    await waitFor(() => assert.equal(onChanged.mock.calls.length, 1));
    assert.deepEqual(sent, [{
      path: '/api/projects/id-alpha/alert-destination', method: 'PUT',
      body: { provider: 'discord', mode: 'webhook', server: null, fields: { webhook_id: '1234', token: 'secret' } },
    }]);
    // Already on: not switched again
    assert.deepEqual(setAlertsOn.mock.calls, []);
  });

  it('ask for a server and a method where the provider has them', async () => {
    show();
    await choose('matrix');
    fireEvent.change(screen.getByLabelText('Server'), { target: { value: 'work' } });
    screen.getByLabelText('Configuration method');
    fireEvent.change(screen.getByLabelText('Access token'), { target: { value: 'tok' } });
    fireEvent.click(saveButton());
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { provider: 'matrix', mode: 'token', server: 'work', fields: { token: 'tok' } });
  });

  it("start at the project's own destination when one is saved, and go back to the deployment's channels", async () => {
    show({ alert_destination_configured: true });
    await screen.findByLabelText('Send finding alerts to');
    assert.equal(chosen(), "This project's own destination (saved)");
    await choose('');
    fireEvent.click(saveButton());
    await waitFor(() => assert.deepEqual(sent, [{ path: '/api/projects/id-alpha/alert-destination', method: 'DELETE', body: undefined }]));
  });

  it('are switched off with "No alerts", sending no destination', async () => {
    const { setAlertsOn } = show();
    await choose('-no-alerts-');
    fireEvent.click(saveButton());
    await waitFor(() => assert.deepEqual(setAlertsOn.mock.calls, [[false]]));
    assert.deepEqual(sent, []);
  });

  it("start at \"No alerts\" while off, and are switched on with the deployment's channels or a destination", async () => {
    const first = show({}, { alertsOn: false });
    await screen.findByLabelText('Send finding alerts to');
    assert.equal(chosen(), 'No alerts');
    await choose('');
    fireEvent.click(saveButton());
    await waitFor(() => assert.deepEqual(first.setAlertsOn.mock.calls, [[true]]));
    assert.deepEqual(sent, []);
    cleanup();

    const second = show({}, { alertsOn: false });
    await choose('discord');
    fireEvent.change(screen.getByLabelText('Webhook ID'), { target: { value: '1234' } });
    fireEvent.change(screen.getByLabelText('Token'), { target: { value: 'secret' } });
    fireEvent.click(saveButton());
    await waitFor(() => assert.deepEqual(second.setAlertsOn.mock.calls, [[true]]));
    assert.equal(sent.length, 1);
  });

  it('are only shown to someone who may not change them', () => {
    show({ alert_destination_configured: true }, { manage: false });
    screen.getByText("This project's own destination");
    assert.equal(screen.queryByLabelText('Send finding alerts to'), null);
    assert.ok(!vi.mocked(apiJson).mock.calls.some(([path]) => path === ALERT_OPTIONS));
  });

  it('cannot change once the data is being deleted', () => {
    show({ phase: 'expunging_raw', alert_destination_configured: true });
    assert.equal(screen.queryByLabelText('Send finding alerts to'), null);
    assert.ok(!vi.mocked(apiJson).mock.calls.some(([path]) => path === ALERT_OPTIONS));
  });
});

describe("a project's alert filters", () => {
  const FILTERS_PATH = '/api/projects/id-alpha/alert-filters';
  /** @param {RegExp | string} name */
  const box = (name) => /** @type {HTMLInputElement} */ (screen.getByLabelText(name));

  it('show what is saved, under the destination', async () => {
    show();
    assert.equal(/** @type {HTMLInputElement} */ (await screen.findByLabelText(/Minimum severity/)).value, '4');
    assert.equal(box(/Included categories/).value, 'credential, pii');
    assert.equal(box(/Included file paths/).value, '^/etc/');
    assert.ok(within(screen.getByRole('form', { name: 'Alert destination' })).getByRole('group', { name: 'Filters' }));
    assert.equal(screen.getAllByRole('button', { name: 'Save' }).length, 1);
  });

  it('are saved, parsed, with the one Save, leaving the destination alone', async () => {
    const { setAlertsOn } = show();
    fireEvent.change(await screen.findByLabelText(/Minimum severity/), { target: { value: '7' } });
    fireEvent.change(box(/Excluded categories/), { target: { value: ' misc, ,informational ' } });
    fireEvent.change(box(/Excluded file paths/), { target: { value: '\\.bak$\n\n  \n^/tmp/' } });
    fireEvent.click(saveButton());
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent, [{
      path: FILTERS_PATH, method: 'PUT',
      body: { ...FILTERS, minimum_severity: 7, category_excluded: ['misc', 'informational'], file_path_excluded_regex: ['\\.bak$', '^/tmp/'] },
    }]);
    assert.deepEqual(setAlertsOn.mock.calls, []);
    await waitFor(() => assert.equal(saveButton().disabled, true));
  });

  it('are saved before a new destination, which a refused filter leaves unsaved', async () => {
    vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string, body?: unknown }} */ { method = 'GET', body } = {}) => {
      if (method === 'GET') return path === ALERT_OPTIONS ? [DISCORD, MATRIX] : FILTERS;
      sent.push({ path, method, body });
      if (path === FILTERS_PATH) throw Object.assign(new Error('Invalid regular expression: ('), { status: 422 });
      return {};
    });
    show();
    fireEvent.change(await screen.findByLabelText(/Included file paths/), { target: { value: '(' } });
    await choose('discord');
    fireEvent.change(screen.getByLabelText('Webhook ID'), { target: { value: '1234' } });
    fireEvent.change(screen.getByLabelText('Token'), { target: { value: 'secret' } });
    fireEvent.click(saveButton());
    await screen.findByText(/Invalid regular expression/);
    assert.deepEqual(sent.map((call) => call.path), [FILTERS_PATH]);
    assert.equal(box(/Included file paths/).value, '(');
  });

  it('go as soon as "No alerts" is chosen, and are not saved with it', async () => {
    const { setAlertsOn } = show();
    fireEvent.change(await screen.findByLabelText(/Minimum severity/), { target: { value: '9' } });
    await choose('-no-alerts-');
    assert.equal(screen.queryByRole('group', { name: 'Filters' }), null);
    fireEvent.click(saveButton());
    await waitFor(() => assert.deepEqual(setAlertsOn.mock.calls, [[false]]));
    assert.deepEqual(sent, []);
  });

  it('are not shown, nor read, while the alerts are off and cannot be changed', async () => {
    show({}, { manage: false, alertsOn: false });
    await screen.findByText('No alerts');
    assert.equal(screen.queryByRole('group', { name: 'Filters' }), null);
    assert.ok(!vi.mocked(apiJson).mock.calls.some(([path]) => path === FILTERS_PATH));
  });

  it('are shown as text without project:ManageTools, or once the data is being deleted', async () => {
    features.llm = true;
    for (const [overrides, manage] of /** @type {const} */ ([[{}, false], [{ phase: 'expunging_raw' }, true]])) {
      show(overrides, { manage });
      const group = within(await screen.findByRole('group', { name: 'Filters' }));
      /** The value shown for TERM. @param {string} term */
      const value = async (term) => (await group.findByText(term)).nextElementSibling?.textContent;
      assert.equal(await value('Minimum severity'), '4');
      assert.equal(await value('LLM triage values to alert on'), 'True positive');
      assert.equal(await value('Included categories'), 'credential, pii');
      assert.equal(await value('Excluded categories'), 'None');
      assert.equal(await value('Included file paths'), '^/etc/');
      assert.equal(await value('Excluded file paths'), 'None');
      // No fields, greyed or not
      assert.equal(group.queryByRole('textbox'), null);
      assert.equal(group.queryByRole('spinbutton'), null);
      assert.equal(group.queryByRole('checkbox'), null);
      assert.equal(screen.queryByRole('button', { name: 'Save' }), null);
      cleanup();
    }
  });

  it('offer the LLM triage values only with LLM triage', async () => {
    features.llm = true;
    show();
    await screen.findByLabelText(/Minimum severity/);
    fireEvent.click(box('Needs review'));
    fireEvent.click(box('True positive'));
    fireEvent.click(saveButton());
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(/** @type {any} */ (sent[0].body).llm_triage_values_to_alert, ['needs_review']);
    cleanup();
    features.llm = false;
    show();
    await screen.findByLabelText(/Minimum severity/);
    assert.equal(screen.queryByLabelText('True positive'), null);
  });

  it("say when they can't be read", async () => {
    vi.mocked(apiJson).mockImplementation(async (path) => {
      if (path === ALERT_OPTIONS) return [DISCORD];
      throw Object.assign(new Error('boom'), { status: 500 });
    });
    show();
    await screen.findByText(/Couldn't load the alert filters/);
    assert.equal(screen.queryByLabelText(/Minimum severity/), null);
  });
});
