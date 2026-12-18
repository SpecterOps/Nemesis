import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { contextState, formatCost, formatTokens } from './chatUsage.js';

describe('contextState', () => {
  it('is ok below 60%', () => {
    assert.equal(contextState(0, 200_000).level, 'ok');
    assert.equal(contextState(119_999, 200_000).level, 'ok');
  });

  it('warns from exactly 60%', () => {
    assert.equal(contextState(120_000, 200_000).level, 'warn');
    assert.equal(contextState(169_999, 200_000).level, 'warn');
  });

  it('is urgent from exactly 85%', () => {
    assert.equal(contextState(170_000, 200_000).level, 'danger');
    assert.equal(contextState(199_999, 200_000).level, 'danger');
  });

  it('is full at the limit and over it', () => {
    assert.equal(contextState(200_000, 200_000).level, 'full');
    assert.equal(contextState(250_000, 200_000).level, 'full');
    assert.equal(contextState(250_000, 200_000).percent, 100);
  });

  it('gives the bar width as a percentage', () => {
    assert.equal(contextState(50_000, 200_000).percent, 25);
  });

  it('is ok when there is nothing to compare', () => {
    assert.deepEqual(contextState(5, 0), { level: 'ok', percent: 0 });
    assert.deepEqual(contextState(Number.NaN, 100), { level: 'ok', percent: 0 });
  });
});

describe('formatTokens', () => {
  it('shows small counts as they are', () => {
    assert.equal(formatTokens(0), '0');
    assert.equal(formatTokens(842), '842');
    assert.equal(formatTokens(999), '999');
  });

  it('shows thousands with a decimal below 100k and whole above', () => {
    assert.equal(formatTokens(1000), '1k');
    assert.equal(formatTokens(1234), '1.2k');
    assert.equal(formatTokens(18_200), '18.2k');
    assert.equal(formatTokens(20_000), '20k');
    assert.equal(formatTokens(142_000), '142k');
    assert.equal(formatTokens(200_000), '200k');
  });

  it('shows millions with two decimals, and rolls 999.5k over', () => {
    assert.equal(formatTokens(1_240_000), '1.24M');
    assert.equal(formatTokens(2_000_000), '2M');
    assert.equal(formatTokens(999_600), '1M');
    assert.equal(formatTokens(999_400), '999k');
  });

  it('survives bad input', () => {
    assert.equal(formatTokens(Number.NaN), '0');
    assert.equal(formatTokens(-5), '0');
  });
});

describe('formatCost', () => {
  it('shows dollars and cents', () => {
    assert.equal(formatCost(3.906), '$3.91');
    assert.equal(formatCost(0), '$0.00');
    assert.equal(formatCost(1234.5), '$1,234.50');
  });

  it('marks an estimate with ~', () => {
    assert.equal(formatCost(3.91, { estimated: true }), '~$3.91');
  });

  it('says unknown when there is no cost', () => {
    assert.equal(formatCost(null), 'unknown');
    assert.equal(formatCost(undefined), 'unknown');
  });
});

describe('formatCost under a cent', () => {
  it('shows two significant digits', () => {
    assert.equal(formatCost(0.0043), '$0.0043');
    assert.equal(formatCost(0.00004), '$0.000040');
    assert.equal(formatCost(0.0043, { estimated: true }), '~$0.0043');
  });

  it('keeps cents and larger amounts, and zero', () => {
    assert.equal(formatCost(0.012), '$0.01');
    assert.equal(formatCost(0.01), '$0.01');
    assert.equal(formatCost(0), '$0.00');
    assert.equal(formatCost(0, { estimated: true }), '~$0.00');
    assert.equal(formatCost(3.91, { estimated: true }), '~$3.91');
  });

  it('never rounds a sub-cent amount up past a cent', () => {
    assert.equal(formatCost(0.009996), '$0.01');
  });
});
