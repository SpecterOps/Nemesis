// @vitest-environment jsdom
// The snooze menu and close button shared by the banners above every page.
import assert from 'node:assert/strict';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, it, vi } from 'vitest';

import BannerControls from './BannerControls';
import { SNOOZE_PERIODS } from './bannerDismissal';

const setup = (/** @type {{ allowPermanent?: boolean }} */ props = {}) => {
  const onSnooze = vi.fn();
  const onDismiss = vi.fn();
  render(<BannerControls label="test warning" tone="red" onSnooze={onSnooze} onDismiss={onDismiss} {...props} />);
  return { onSnooze, onDismiss };
};

describe('BannerControls', () => {
  it('snoozes for each period in the menu', () => {
    const { onSnooze } = setup();
    assert.ok(screen.getByLabelText('Test warning options'));
    for (const { label, durationMs } of SNOOZE_PERIODS) {
      fireEvent.click(screen.getByRole('button', { name: label }));
      assert.deepEqual(onSnooze.mock.lastCall, [durationMs]);
    }
  });

  it('dismisses for the tab with ×', () => {
    const { onDismiss } = setup();
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss the test warning for this tab' }));
    assert.deepEqual(onDismiss.mock.calls, [[false]]);
  });

  it("offers Don't show again only where the banner allows it", () => {
    setup();
    assert.equal(screen.queryByRole('button', { name: /show the test warning again/ }), null);
  });

  it("dismisses for good with Don't show again", () => {
    const { onDismiss } = setup({ allowPermanent: true });
    fireEvent.click(screen.getByRole('button', { name: "Don't show the test warning again in this browser" }));
    assert.deepEqual(onDismiss.mock.calls, [[true]]);
  });

  it('closes the menu on Escape', () => {
    setup();
    const menu = /** @type {HTMLDetailsElement} */ (screen.getByLabelText('Test warning options').parentElement);
    menu.open = true;
    fireEvent.keyDown(menu, { key: 'Escape' });
    assert.equal(menu.open, false);
  });
});
