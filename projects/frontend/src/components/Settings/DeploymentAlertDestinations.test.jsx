// @vitest-environment jsdom
// Where the deployment's alerts go, against a stubbed API: what is saved, a new destination, removing one, and no
// form without settings:Manage.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import DeploymentAlertDestinations from './sections/DeploymentAlertDestinations';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));

const DESTINATIONS = '/api/system/alert-destinations';
const OPTIONS = '/api/system/alert-destination-options';
const DISCORD = {
  provider: 'discord', label: 'Discord', servers: [], modes: [{
    mode: 'webhook', label: 'Webhook', help: 'Your Discord webhook URL ends in two segments.', example: '', fields: [
      { name: 'webhook_id', label: 'Webhook ID', secret: false, required: true, example: '', help: 'The number.' },
      { name: 'token', label: 'Token', secret: true, required: true, example: '', help: 'The last segment.' },
    ],
  }],
};
const SAVED = [
  { purpose: 'alerts', provider: 'slack', provider_label: 'Slack' },
  { purpose: 'feedback', provider: null, provider_label: null },
];

/** @param {string} path @param {{ method?: string }} [init] */
const api = async (path, init) => {
  if (path === DESTINATIONS) return SAVED;
  if (path === OPTIONS) return [DISCORD];
  if (init?.method === 'PUT' || init?.method === 'DELETE') return SAVED;
  throw new Error(`unexpected ${path}`);
};

/** The calls that changed a destination: [method, path, body] */
const changes = () => vi.mocked(apiJson).mock.calls
  .filter(([, init]) => init?.method)
  .map(([path, init]) => [init?.method, path, init?.body]);

describe("the deployment's alert destinations", () => {
  beforeEach(() => {
    vi.mocked(apiJson).mockReset();
    vi.mocked(apiJson).mockImplementation(api);
  });

  it('show the provider each uses, or what happens without one', async () => {
    render(<DeploymentAlertDestinations manage />);
    const alerts = await screen.findByRole('form', { name: 'Finding alerts' });
    assert.ok(within(alerts).getByText('Slack'));
    const select = /** @type {HTMLSelectElement} */ (within(alerts).getByLabelText('Send finding alerts to'));
    assert.equal(select.options[select.selectedIndex].text, 'Slack (saved)');
    const feedback = screen.getByRole('form', { name: 'File feedback' });
    assert.ok(within(feedback).getByText('With finding alerts'));
    // Nothing changed yet: nothing to save
    assert.ok(within(alerts).getByRole('button', { name: 'Save' }).hasAttribute('disabled'));
  });

  it('save a new destination, which is sent once and not kept in the page', async () => {
    const user = userEvent.setup();
    render(<DeploymentAlertDestinations manage />);
    const feedback = await screen.findByRole('form', { name: 'File feedback' });
    await user.selectOptions(within(feedback).getByLabelText('Send file feedback to'), 'discord');
    assert.ok(within(feedback).getByRole('note').textContent?.includes('Your Discord webhook URL'));
    await user.type(within(feedback).getByLabelText('Webhook ID'), '1234');
    await user.type(within(feedback).getByLabelText('Token'), 'secret-token');
    await user.click(within(feedback).getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.deepEqual(changes(), [[
      'PUT', `${DESTINATIONS}/feedback`,
      { provider: 'discord', mode: 'webhook', server: null, fields: { webhook_id: '1234', token: 'secret-token' } },
    ]]));
    // The form starts afresh at what is saved
    await waitFor(() => assert.equal(screen.queryByDisplayValue('secret-token'), null));
  });

  it('remove a destination when nowhere is chosen', async () => {
    const user = userEvent.setup();
    render(<DeploymentAlertDestinations manage />);
    const alerts = await screen.findByRole('form', { name: 'Finding alerts' });
    await user.selectOptions(within(alerts).getByLabelText('Send finding alerts to'), 'Nowhere (no alerts are sent)');
    await user.click(within(alerts).getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.deepEqual(changes(), [['DELETE', `${DESTINATIONS}/alerts`, undefined]]));
  });

  it('are only shown without settings:Manage', async () => {
    render(<DeploymentAlertDestinations manage={false} />);
    assert.ok(await screen.findByText('Slack'));
    assert.ok(screen.getByText('With finding alerts'));
    assert.equal(screen.queryByRole('form'), null);
    assert.ok(!vi.mocked(apiJson).mock.calls.some(([path]) => path === OPTIONS));
  });
});
