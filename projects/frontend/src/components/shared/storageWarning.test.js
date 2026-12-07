import assert from 'node:assert/strict';
import { test } from 'vitest';
import { formatAvailableBytes, getStorageWarningModel } from './storageWarning.js';

test('healthy and disabled storage states hide the banner', () => {
  assert.deepEqual(getStorageWarningModel({ enabled: true, status: 'ok' }), { kind: 'hidden' });
  assert.deepEqual(getStorageWarningModel({ enabled: false, status: 'low' }), { kind: 'hidden' });
  assert.deepEqual(getStorageWarningModel({ enabled: true, status: 'disabled' }), { kind: 'hidden' });
});

test('low storage includes configured threshold and actual free space for low disks', () => {
  assert.deepEqual(
    getStorageWarningModel({
      enabled: true,
      threshold_percent: 12,
      status: 'low',
      disks: [
        { path: '/storage', free_percent: 4.5, available_bytes: 1_610_612_736, low: true },
        { path: '/archive', free_percent: 60, available_bytes: 64_424_509_440, low: false }
      ]
    }),
    {
      kind: 'low',
      thresholdPercent: 12,
      disks: [{ path: '/storage', freePercent: 4.5, available: '1.5 GB' }]
    }
  );
});

test('unavailable and malformed responses never become healthy', () => {
  assert.deepEqual(getStorageWarningModel({ enabled: true, status: 'unavailable' }), { kind: 'unavailable' });
  assert.deepEqual(getStorageWarningModel({ enabled: true, status: 'low', disks: [] }), { kind: 'unavailable' });
  assert.deepEqual(getStorageWarningModel(null), { kind: 'unavailable' });
});

test('formats available bytes in readable binary units', () => {
  assert.equal(formatAvailableBytes(0), '0 B');
  assert.equal(formatAvailableBytes(900), '900 B');
  assert.equal(formatAvailableBytes(1_073_741_824), '1.0 GB');
  assert.equal(formatAvailableBytes(-1), null);
});
