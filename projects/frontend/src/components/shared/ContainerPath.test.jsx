// @vitest-environment jsdom
import assert from 'node:assert/strict';
import { render } from '@testing-library/react';
import { it } from 'vitest';

import ContainerPath from './ContainerPath';

it('marks each container boundary and keeps the path text as is', () => {
  const { container } = render(<p><ContainerPath path="/C:/outer.zip!/inner.7z!/f.txt" /></p>);
  assert.equal(container.textContent, '/C:/outer.zip!/inner.7z!/f.txt');
  const marks = container.querySelectorAll('span[title^="Container boundary"]');
  assert.equal(marks.length, 2);
});

it('leaves a path outside containers alone', () => {
  const { container } = render(<p><ContainerPath path="/C:/Users/wow!" /></p>);
  assert.equal(container.textContent, '/C:/Users/wow!');
  assert.equal(container.querySelectorAll('span').length, 0);
});
