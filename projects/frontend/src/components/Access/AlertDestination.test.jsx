// @vitest-environment jsdom
// Where a project's finding alerts go: a write-only destination of its own, set and removed with project:ManageTools.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';

import AlertDestination, { ALERT_OPTIONS } from './AlertDestination';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));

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

/** @param {Record<string, unknown>} [overrides] */
const project = (overrides = {}) => ({ id: 'id-alpha', name: 'alpha', phase: 'active', alert_destination_configured: false, ...overrides });

/** @type {{ path: string, method: string, body: unknown }[]} */
let sent;
beforeEach(() => {
  sent = [];
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string, body?: unknown }} */ { method = 'GET', body } = {}) => {
    if (method === 'GET') return path === ALERT_OPTIONS ? [DISCORD, MATRIX] : [];
    sent.push({ path, method, body });
    return {};
  });
});

/** @param {Record<string, unknown>} [overrides] @param {boolean} [manage] */
const show = (overrides, manage = true) => {
  const onChanged = vi.fn(async () => {});
  render(<AlertDestination project={/** @type {any} */ (project(overrides))} manage={manage} onChanged={onChanged} />);
  return onChanged;
};

describe('a project\'s alert destination', () => {
  it('is saved from the provider\'s fields, a secret typed as a password, and not kept in the page', async () => {
    const onChanged = show();
    fireEvent.change(await screen.findByLabelText('Send finding alerts to'), { target: { value: 'discord' } });
    fireEvent.change(screen.getByLabelText('Webhook ID'), { target: { value: '1234' } });
    const token = /** @type {HTMLInputElement} */ (screen.getByLabelText('Token'));
    assert.equal(token.type, 'password');
    fireEvent.change(token, { target: { value: 'secret' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save alert destination' }));
    await waitFor(() => assert.equal(onChanged.mock.calls.length, 1));
    assert.deepEqual(sent, [{
      path: '/api/projects/id-alpha/alert-destination', method: 'PUT',
      body: { provider: 'discord', mode: 'webhook', server: null, fields: { webhook_id: '1234', token: 'secret' } },
    }]);
    await waitFor(() => assert.equal(screen.queryByLabelText('Token'), null));
  });

  it('asks for a server and a method where the provider has them', async () => {
    show();
    fireEvent.change(await screen.findByLabelText('Send finding alerts to'), { target: { value: 'matrix' } });
    fireEvent.change(screen.getByLabelText('Server'), { target: { value: 'work' } });
    screen.getByLabelText('Configuration method');
    fireEvent.change(screen.getByLabelText('Access token'), { target: { value: 'tok' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save alert destination' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { provider: 'matrix', mode: 'token', server: 'work', fields: { token: 'tok' } });
  });

  it('says where alerts go, and goes back to the deployment\'s channels', async () => {
    show({ alert_destination_configured: true });
    screen.getByText(/go to this project's own destination/);
    fireEvent.click(screen.getByRole('button', { name: "Use the deployment's channels" }));
    await waitFor(() => assert.deepEqual(sent, [{ path: '/api/projects/id-alpha/alert-destination', method: 'DELETE', body: undefined }]));
  });

  it('asks for a provider before saving', async () => {
    show();
    await screen.findByLabelText('Send finding alerts to');
    fireEvent.click(screen.getByRole('button', { name: 'Save alert destination' }));
    await screen.findByText('Choose where the alerts go.');
    assert.deepEqual(sent, []);
  });

  it('is only shown to someone who may not change it, and once the data is being deleted', async () => {
    show({ alert_destination_configured: true }, false);
    screen.getByText(/go to this project's own destination/);
    assert.equal(screen.queryByRole('button', { name: "Use the deployment's channels" }), null);
    assert.equal(screen.queryByLabelText('Send finding alerts to'), null);
    assert.ok(!vi.mocked(apiJson).mock.calls.some(([path]) => path === ALERT_OPTIONS));
  });

  it('cannot change once the data is being deleted', () => {
    show({ phase: 'expunging_raw', alert_destination_configured: true });
    assert.equal(screen.queryByRole('button', { name: "Use the deployment's channels" }), null);
    assert.ok(!vi.mocked(apiJson).mock.calls.some(([path]) => path === ALERT_OPTIONS));
  });
});
