import assert from 'node:assert/strict';
import { beforeEach, describe, it, vi } from 'vitest';

import { setActiveProject } from './activeProject.js';
import { apiFetch, apiJson, errorDetail, fileSaveUrl, httpError, isAssistantsOff, onProjectAccessEnded, sameOriginPath, suggestedFilename, withAuthorization } from './api.js';
import { clearSession, getToken, onSessionChange, parseSession, setSession } from './session.js';

const ORIGIN = 'https://nemesis.example.test';
const FUTURE = new Date(Date.now() + 3600_000).toISOString();
const ALPHA = '0b6f3c1e-6a39-4d4e-9a57-3f5c2d1e8a01';

function respond(status = 200, body = {}, headers = {}) {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

describe('sameOriginPath', () => {
  it('gives the path of relative and same-origin URLs', () => {
    assert.equal(sameOriginPath('/api/files?x=1', ORIGIN), '/api/files');
    assert.equal(sameOriginPath(`${ORIGIN}/hasura/v1/graphql`, ORIGIN), '/hasura/v1/graphql');
    assert.equal(sameOriginPath(new URL('/api/x#y', ORIGIN), ORIGIN), '/api/x');
  });

  it('gives null for another origin, including protocol-relative URLs', () => {
    assert.equal(sameOriginPath('https://evil.example.test/api/files', ORIGIN), null);
    assert.equal(sameOriginPath('//evil.example.test/api/files', ORIGIN), null);
    assert.equal(sameOriginPath('http://nemesis.example.test/api/files', ORIGIN), null);
  });
});

describe('withAuthorization', () => {
  it('adds the token to same-origin requests', () => {
    assert.equal(withAuthorization('/api/files', undefined, 'nms_t', ORIGIN).get('Authorization'), 'Bearer nms_t');
  });

  it('keeps the other headers', () => {
    const headers = withAuthorization('/api/files', { 'Content-Type': 'application/json' }, 'nms_t', ORIGIN);
    assert.equal(headers.get('Content-Type'), 'application/json');
  });

  it('never sends the token to another origin', () => {
    const headers = withAuthorization('https://evil.example.test/collect', undefined, 'nms_t', ORIGIN);
    assert.equal(headers.has('Authorization'), false);
  });

  it('adds nothing when signed out', () => {
    assert.equal(withAuthorization('/api/files', undefined, null, ORIGIN).has('Authorization'), false);
  });

  it('names the active project by its id, as it is', () => {
    const headers = withAuthorization('/hasura/v1/graphql', undefined, 'nms_t', ORIGIN, ALPHA);
    assert.equal(headers.get('X-Nemesis-Project'), ALPHA);
  });

  it('names no project when none is active, nor to another origin', () => {
    assert.equal(withAuthorization('/api/files', undefined, 'nms_t', ORIGIN, '').has('X-Nemesis-Project'), false);
    const elsewhere = withAuthorization('https://evil.example.test/x', undefined, 'nms_t', ORIGIN, ALPHA);
    assert.equal(elsewhere.has('X-Nemesis-Project'), false);
  });
});

describe('parseSession', () => {
  it('accepts a token that has not expired', () => {
    const raw = JSON.stringify({ token: 'nms_t', expires_at: FUTURE });
    assert.deepEqual(parseSession(raw), { token: 'nms_t', expires_at: FUTURE });
  });

  it('rejects expired, malformed and incomplete values', () => {
    const past = new Date(Date.now() - 1000).toISOString();
    for (const raw of [
      null,
      '',
      'not json',
      '{}',
      JSON.stringify({ token: 'nms_t' }),
      JSON.stringify({ token: 'nms_t', expires_at: 'soon' }),
      JSON.stringify({ token: 'nms_t', expires_at: past }),
      JSON.stringify({ token: '', expires_at: FUTURE }),
      JSON.stringify({ token: 7, expires_at: FUTURE }),
    ]) {
      assert.equal(parseSession(raw), null, String(raw));
    }
  });
});

describe('apiFetch', () => {
  /** @type {any} */
  let fetchMock;

  beforeEach(() => {
    clearSession();
    fetchMock = vi.fn(async () => respond());
    globalThis.fetch = fetchMock;
  });

  it('sends the session token', async () => {
    setSession({ token: 'nms_t', expires_at: FUTURE });
    await apiFetch('/api/files', { method: 'POST', headers: { 'X-Test': '1' } });
    const [url, init] = fetchMock.mock.calls[0];
    assert.equal(url, '/api/files');
    assert.equal(init.method, 'POST');
    assert.equal(init.headers.get('Authorization'), 'Bearer nms_t');
    assert.equal(init.headers.get('X-Test'), '1');
  });

  it('names the active project by its id', async () => {
    setSession({ token: 'nms_t', expires_at: FUTURE });
    setActiveProject(ALPHA);
    await apiFetch('/api/files');
    setActiveProject('');
    await apiFetch('/api/files');
    assert.equal(fetchMock.mock.calls[0][1].headers.get('X-Nemesis-Project'), ALPHA);
    assert.equal(fetchMock.mock.calls[1][1].headers.has('X-Nemesis-Project'), false);
  });

  it('ends the session when the server refuses the token', async () => {
    setSession({ token: 'nms_t', expires_at: FUTURE });
    /** @type {(import('./session.js').Session | null)[]} */
    const seen = [];
    const stop = onSessionChange((session) => seen.push(session));
    fetchMock.mockImplementation(async () => respond(401, { detail: 'Authentication required' }));
    const response = await apiFetch('/api/files');
    stop();
    assert.equal(response.status, 401);
    assert.equal(getToken(), null);
    assert.deepEqual(seen, [null]);
  });

  it('keeps the session on a refused sign-in and on other errors', async () => {
    setSession({ token: 'nms_t', expires_at: FUTURE });
    fetchMock.mockImplementation(async () => respond(401));
    await apiFetch('/api/auth/login', { method: 'POST' });
    await apiFetch('/api/auth/sso/token', { method: 'POST' });
    fetchMock.mockImplementation(async () => respond(403, { detail: 'Missing permission: files:List' }));
    await apiFetch('/api/files');
    fetchMock.mockImplementation(async () => respond(500));
    await apiFetch('/api/files');
    assert.equal(getToken(), 'nms_t');
  });

  it('does not end a session that began while the refused request was under way', async () => {
    setSession({ token: 'nms_old', expires_at: FUTURE });
    fetchMock.mockImplementation(async () => {
      setSession({ token: 'nms_new', expires_at: FUTURE });
      return respond(401);
    });
    await apiFetch('/api/files');
    assert.equal(getToken(), 'nms_new');
  });

  it('does not treat an expired stored session as signed in', async () => {
    setSession({ token: 'nms_t', expires_at: new Date(Date.now() - 1000).toISOString() });
    await apiFetch('/api/files');
    assert.equal(fetchMock.mock.calls[0][1].headers.has('Authorization'), false);
  });

  it('tells the listeners when the access to the active project has ended, naming it', async () => {
    setSession({ token: 'nms_t', expires_at: FUTURE });
    setActiveProject(ALPHA);
    /** @type {string[]} */
    const ended = [];
    const stop = onProjectAccessEnded((project) => ended.push(project));
    fetchMock.mockImplementation(async () => respond(403, { detail: 'project_access_ended' }));
    const response = await apiFetch('/api/files');
    // The caller still reads the answer
    assert.deepEqual(await response.json(), { detail: 'project_access_ended' });
    fetchMock.mockImplementation(async () => respond(403, { detail: 'Missing permission: files:Upload' }));
    await apiFetch('/api/files');
    stop();
    setActiveProject('');
    assert.deepEqual(ended, [ALPHA]);
    assert.equal(getToken(), 'nms_t');
  });

  it('says plainly that the access has ended', async () => {
    setActiveProject(ALPHA);
    fetchMock.mockImplementation(async () => respond(403, { detail: 'project_access_ended' }));
    await assert.rejects(apiJson('/api/files'), { message: 'Your access to this project has ended.', status: 403 });
    setActiveProject('');
  });
});

describe('apiJson', () => {
  beforeEach(() => {
    clearSession();
  });

  it('sends JSON and returns the JSON answer', async () => {
    /** @type {any} */
    const fetchMock = vi.fn(async () => respond(201, { id: 'u1' }));
    globalThis.fetch = fetchMock;
    assert.deepEqual(await apiJson('/api/users', { method: 'POST', body: { username: 'bob' } }), { id: 'u1' });
    const init = fetchMock.mock.calls[0][1];
    assert.equal(init.body, '{"username":"bob"}');
    assert.equal(init.headers.get('Content-Type'), 'application/json');
  });

  it('returns null for an empty answer', async () => {
    globalThis.fetch = vi.fn(async () => respond(204));
    assert.equal(await apiJson('/api/users/u1', { method: 'DELETE' }), null);
  });

  it('throws the reason the server gave', async () => {
    globalThis.fetch = vi.fn(async () => respond(409, { detail: 'A user with that name already exists' }));
    await assert.rejects(apiJson('/api/users', { method: 'POST', body: {} }), { message: /already exists/, status: 409 });
  });
});

describe('errorDetail', () => {
  it('reads a validation error list', async () => {
    const response = respond(422, { detail: [{ loc: ['body', 'password'], msg: 'String should have at least 12 characters' }] });
    assert.equal(await errorDetail(response), 'password: String should have at least 12 characters');
  });

  it('falls back to the status', async () => {
    assert.equal(await errorDetail(new Response('<html>', { status: 502 })), 'Request failed (502)');
  });
});

describe('suggestedFilename', () => {
  const withDisposition = (/** @type {string} */ value) => new Response('', { headers: { 'Content-Disposition': value } });

  it('reads the plain and the encoded form', () => {
    assert.equal(suggestedFilename(withDisposition('attachment; filename="report.pdf"')), 'report.pdf');
    assert.equal(suggestedFilename(withDisposition("attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.txt")), 'résumé.txt');
    assert.equal(suggestedFilename(new Response('')), null);
  });
});

describe('fileSaveUrl', () => {
  it('asks the server to save the file, naming it by its object id only', () => {
    assert.equal(fileSaveUrl('abc'), '/api/files/abc?download=true');
  });
});

describe('isAssistantsOff', () => {
  it("recognizes the server's refusal while the AI assistants are off, in plain words", async () => {
    const error = await httpError(Response.json({ detail: 'assistants_off' }, { status: 409 }));
    assert.equal(isAssistantsOff(error), true);
    assert.match(error.message, /^AI assistants are switched off for this project or for the whole deployment\./);
    assert.equal(isAssistantsOff(await httpError(Response.json({ detail: 'conflict' }, { status: 409 }))), false);
  });
});
