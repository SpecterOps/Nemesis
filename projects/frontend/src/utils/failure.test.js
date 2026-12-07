import assert from 'node:assert/strict';
import { describe, it, vi } from 'vitest';

import { reportFailure, toFailure } from './failure.js';

describe('toFailure', () => {
  it("puts web-api's explanation after what couldn't be done, its details as details", () => {
    const error = Object.assign(new Error('The decompiler service isn\'t reachable'), { status: 503, details: 'ConnectError' });
    assert.deepEqual(toFailure(error, "Couldn't load the decompilers"), {
      message: "Couldn't load the decompilers. The decompiler service isn't reachable.",
      details: 'ConnectError',
    });
  });

  it('keeps an unexplained HTTP status for the details', () => {
    const error = Object.assign(new Error('Request failed (502)'), { status: 502 });
    assert.deepEqual(toFailure(error, "Couldn't load the files."), { message: "Couldn't load the files.", details: 'HTTP 502' });
  });

  it('explains a request that got no answer', () => {
    assert.deepEqual(toFailure(new TypeError('Failed to fetch'), "Couldn't save the rule"), {
      message: "Couldn't save the rule. Nemesis couldn't be reached; check your connection and try again.",
      details: 'Failed to fetch',
    });
  });

  it('keeps any other error, a GraphQL one or a bug, for the details', () => {
    assert.deepEqual(toFailure(new Error('field "x" not found in type: query_root'), "Couldn't load the findings"), {
      message: "Couldn't load the findings.",
      details: 'field "x" not found in type: query_root',
    });
    assert.deepEqual(toFailure('boom', 'Upload failed'), { message: 'Upload failed.', details: 'boom' });
    assert.deepEqual(toFailure(undefined, 'Upload failed'), { message: 'Upload failed.' });
  });
});

describe('reportFailure', () => {
  it('logs the failure with the error, and returns it', () => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => {});
    const error = new Error('boom');
    assert.deepEqual(reportFailure(error, 'Upload failed'), { message: 'Upload failed.', details: 'boom' });
    assert.deepEqual(log.mock.calls[0], ['Upload failed.', 'boom', error]);
  });
});

describe('an error that is not an Error', () => {
  it('keeps the message of anything shaped like one, and a thrown string', () => {
    assert.deepEqual(toFailure({ message: 'field not found' }, "Couldn't load the files"), {
      message: "Couldn't load the files.",
      details: 'field not found',
    });
    assert.deepEqual(toFailure('boom', "Couldn't load the files"), { message: "Couldn't load the files.", details: 'boom' });
    assert.deepEqual(toFailure(undefined, "Couldn't load the files"), { message: "Couldn't load the files." });
  });
});
