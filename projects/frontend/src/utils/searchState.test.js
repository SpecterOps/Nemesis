import assert from 'node:assert/strict';
import test from 'node:test';
import { emptySearchFilters, hasSearchFilters, readSearchFilters, searchReturnPath, writeSearchParams } from './searchState.js';

test('query and filters round-trip through the URL', () => {
  const filters = { pathPattern: '*.txt', sourcePattern: 'host://*', agentPattern: 'a1', project: 'P-1', dateRange: 'week' };
  const params = writeSearchParams('pass word', filters);
  assert.equal(params.toString(), 'q=pass+word&path=*.txt&source=host%3A%2F%2F*&agent=a1&project=P-1&date=week');
  const back = new URLSearchParams(params.toString());
  assert.equal(back.get('q'), 'pass word');
  assert.deepEqual(readSearchFilters(back), filters);
});

test('defaults are left out of the URL and restored when missing', () => {
  assert.equal(writeSearchParams('', emptySearchFilters()).toString(), '');
  assert.deepEqual(readSearchFilters(new URLSearchParams('')), emptySearchFilters());
});

test('an unknown date range falls back to any', () => {
  assert.equal(readSearchFilters(new URLSearchParams('date=forever')).dateRange, 'any');
});

test('hasSearchFilters detects any non-default filter', () => {
  assert.equal(hasSearchFilters(emptySearchFilters()), false);
  assert.equal(hasSearchFilters({ ...emptySearchFilters(), dateRange: 'day' }), true);
});

test('searchReturnPath only returns to the search page', () => {
  assert.equal(searchReturnPath('/search?q=x&path=*.txt'), '/search?q=x&path=*.txt');
  assert.equal(searchReturnPath('/search'), '/search');
  assert.equal(searchReturnPath('/searchevil'), '/search');
  assert.equal(searchReturnPath('https://evil.example/search?q='), '/search');
  assert.equal(searchReturnPath('//evil.example'), '/search');
  assert.equal(searchReturnPath(undefined), '/search');
});
