import assert from 'node:assert/strict';
import { test } from 'vitest';
import {
  CONTAINER_SEPARATOR, containerContentsFolder, containerName, containerPathParts, fileBrowserUrl,
} from './containerPath.js';

test('the separator matches the backend', () => {
  assert.equal(CONTAINER_SEPARATOR, '!/');
});

test('containerPathParts cuts at each container boundary', () => {
  assert.deepEqual(containerPathParts('/C:/Users/a.txt'), ['/C:/Users/a.txt']);
  assert.deepEqual(containerPathParts('/C:/collect.zip!/Users/a.txt'), ['/C:/collect.zip', 'Users/a.txt']);
  assert.deepEqual(containerPathParts('/x/outer.zip!/inner.7z!/f.txt'), ['/x/outer.zip', 'inner.7z', 'f.txt']);
  assert.deepEqual(containerPathParts('/C:/wow!'), ['/C:/wow!']);
});

test('containerName drops the contents marker only', () => {
  assert.equal(containerName('collect.zip!'), 'collect.zip');
  assert.equal(containerName('Users'), 'Users');
  assert.equal(containerName('!'), '!');
});

test('containerContentsFolder is the browser folder of a container', () => {
  assert.equal(containerContentsFolder('/C:/collect.zip'), 'C:/collect.zip!');
  assert.equal(containerContentsFolder('collect.zip'), 'collect.zip!');
});

test('fileBrowserUrl encodes every value', () => {
  const url = fileBrowserUrl({ projectId: 'p 1', source: 'host://ws01', path: 'C:/a #1&b?.zip!' });
  assert.equal(url, '/file-browser?project=p+1&source=host%3A%2F%2Fws01&path=C%3A%2Fa+%231%26b%3F.zip%21');
  const params = new URL(url, 'https://x').searchParams;
  assert.equal(params.get('path'), 'C:/a #1&b?.zip!');
  assert.equal(fileBrowserUrl({ projectId: 'p', source: 's' }), '/file-browser?project=p&source=s');
});
