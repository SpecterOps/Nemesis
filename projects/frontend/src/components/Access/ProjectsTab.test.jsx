// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { expect, test, vi } from 'vitest';

import { apiJson } from '@/utils/api';

import ProjectsTab from './ProjectsTab';

vi.mock('@/utils/api', () => ({ apiJson: vi.fn() }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ can: () => true }) }));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => ({ reloadProjects: async () => {} }) }));

test('a manager can create a write-only destination and clear it', async () => {
  let created = false;
  let configured = false;
  vi.mocked(apiJson).mockImplementation(async (path, options) => {
    if (path === '/api/projects/alert-destination-options') {
      return [{ provider: 'discord', label: 'Discord', servers: [], modes: [{ mode: 'webhook', label: 'Webhook',
        fields: [{ name: 'webhook_id', label: 'Webhook ID', secret: false, required: true },
          { name: 'token', label: 'Token', secret: true, required: true }] }] }];
    }
    if (path === '/api/projects' && options?.method === 'POST') {
      created = true;
      configured = true;
      return {};
    }
    if (path === '/api/projects') {
      return created ? [{ name: 'alpha', members: 0, alert_destination_configured: configured }] : [];
    }
    if (path === '/api/projects/alpha' && options?.method === 'PATCH') {
      configured = false;
      return {};
    }
    throw new Error(`Unexpected API path ${path}`);
  });

  render(<ProjectsTab />);
  await screen.findByRole('option', { name: 'Discord' });
  expect(screen.queryByRole('option', { name: 'Slack' })).toBeNull();
  fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'alpha' } });
  fireEvent.change(screen.getByLabelText('Alert provider'), { target: { value: 'discord' } });
  fireEvent.change(screen.getByLabelText('Webhook ID'), { target: { value: '12345' } });
  const token = screen.getByLabelText('Token');
  expect(token.getAttribute('type')).toBe('password');
  fireEvent.change(token, { target: { value: 'test-secret' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create' }));
  await screen.findByText(/Project alert destination configured/);
  expect(apiJson).toHaveBeenCalledWith('/api/projects', {
    method: 'POST', body: { name: 'alpha', description: '', alert_destination: {
      provider: 'discord', mode: 'webhook', server: null, fields: { webhook_id: '12345', token: 'test-secret' },
    } },
  });
  await waitFor(() => expect(screen.queryByLabelText('Token')).toBeNull());
  const project = screen.getByRole('listitem');
  fireEvent.click(within(project).getByRole('button', { name: 'Alert destination' }));
  expect(within(project).queryByLabelText('Token')).toBeNull();
  fireEvent.click(within(project).getByRole('button', { name: 'Save alert destination' }));
  await screen.findByText(/Shared alert destination/);
  expect(apiJson).toHaveBeenCalledWith('/api/projects/alpha', {
    method: 'PATCH', body: { alert_destination: null },
  });
});
