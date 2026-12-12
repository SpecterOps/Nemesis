// @vitest-environment jsdom
// The credentials page shows a tab for each kind of credential data the user may see in the active project.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import { beforeEach, describe, it, vi } from 'vitest';

import ChromiumDpapi from './ChromiumDpapi';

const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ can: (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n)) }),
}));
// The tabs load their own data: stand-ins that say which one is shown
vi.mock('../Chromium/ChromiumHistory', () => ({ default: () => <p>history table</p> }));
vi.mock('../Chromium/ChromiumDownloads', () => ({ default: () => null }));
vi.mock('../Chromium/ChromiumLogins', () => ({ default: () => null }));
vi.mock('../Chromium/ChromiumCookies', () => ({ default: () => null }));
vi.mock('../Chromium/ChromiumStateKeys', () => ({ default: () => null }));
vi.mock('../Dpapi/DpapiMasterKeys', () => ({ default: () => <p>master keys table</p> }));
vi.mock('../Dpapi/DpapiDomainBackupKeys', () => ({ default: () => null }));
vi.mock('../Dpapi/DpapiSubmitCredential', () => ({ default: () => <p>submit form</p> }));

const tabs = () => screen.getAllByRole('button').map((b) => b.textContent);

beforeEach(() => {
  me.held = [];
});

describe('ChromiumDpapi', () => {
  it('shows only the DPAPI tabs to someone who may view DPAPI data, starting on the first', () => {
    me.held = ['credentials:ViewDpapi'];
    render(<ChromiumDpapi />);
    assert.deepEqual(tabs(), ['Master Keys', 'Domain Backup Keys']);
    screen.getByText('master keys table');
  });

  it('shows the browser tabs and the submit form to who holds those', () => {
    me.held = ['credentials:ViewChromium', 'credentials:SubmitDpapi'];
    render(<ChromiumDpapi />);
    assert.deepEqual(tabs(), ['History', 'Downloads', 'Logins', 'Cookies', 'State Keys', 'Submit Key Material']);
    screen.getByText('history table');
  });
});
