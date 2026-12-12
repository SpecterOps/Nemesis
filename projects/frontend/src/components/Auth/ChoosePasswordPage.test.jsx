// @vitest-environment jsdom
// The page a user whose password an administrator generated sees instead of the application.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import ChoosePasswordPage from './ChoosePasswordPage';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const auth = vi.hoisted(() => ({ refresh: vi.fn(), logout: vi.fn() }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => auth,
  useCurrentUser: () => ({ id: 'u1', username: 'kim', password_must_change: true }),
}));

beforeEach(() => {
  vi.mocked(apiJson).mockReset();
  auth.refresh.mockReset();
  auth.logout.mockReset();
});

/** @param {string} given @param {string} next @param {string} [again] */
const fill = (given, next, again = next) => {
  fireEvent.change(screen.getByLabelText('Password you were given'), { target: { value: given } });
  fireEvent.change(screen.getByLabelText('New password (at least 12 characters)'), { target: { value: next } });
  fireEvent.change(screen.getByLabelText('New password again'), { target: { value: again } });
};

describe('ChoosePasswordPage', () => {
  it('replaces the generated password, then loads the user again to open the application', async () => {
    vi.mocked(apiJson).mockResolvedValue(null);
    render(<ChoosePasswordPage />);
    screen.getByRole('heading', { name: 'Choose your password' });
    fill('abcde-fghjk-mnpqr-stuvw', 'a password of my own');
    await userEvent.click(screen.getByRole('button', { name: 'Set password and continue' }));
    await waitFor(() => assert.equal(auth.refresh.mock.calls.length, 1));
    assert.deepEqual(vi.mocked(apiJson).mock.calls, [
      ['/api/auth/password', { method: 'PUT', body: { current_password: 'abcde-fghjk-mnpqr-stuvw', new_password: 'a password of my own' } }],
    ]);
  });

  it('stays on the page when the change is refused', async () => {
    vi.mocked(apiJson).mockRejectedValue(new Error('Current password is incorrect'));
    render(<ChoosePasswordPage />);
    fill('wrong', 'a password of my own');
    await userEvent.click(screen.getByRole('button', { name: 'Set password and continue' }));
    await screen.findByText(/Current password is incorrect/);
    assert.equal(auth.refresh.mock.calls.length, 0);
  });

  it('signs out', async () => {
    render(<ChoosePasswordPage />);
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    assert.equal(auth.logout.mock.calls.length, 1);
  });
});
