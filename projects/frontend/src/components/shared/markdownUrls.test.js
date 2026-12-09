// The URL rules for rendered markdown: images only from this origin, links only to http(s), mailto or relative URLs.
import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { allowedImageUrl, allowedLinkHref, BLOCKED_SRC, isExternalLink, markdownUrlTransform } from './markdownUrls.js';

const PAGE = 'https://nemesis.example:7443/files/abc?tab=1';

describe('allowedImageUrl', () => {
  it('allows a relative URL, resolved against the page', () => {
    assert.equal(allowedImageUrl('img/a.png', PAGE), 'https://nemesis.example:7443/files/img/a.png');
    assert.equal(allowedImageUrl('/api/x.png', PAGE), 'https://nemesis.example:7443/api/x.png');
  });

  it('allows an absolute URL of the same origin', () => {
    assert.equal(allowedImageUrl('https://nemesis.example:7443/a.png', PAGE), 'https://nemesis.example:7443/a.png');
    assert.equal(allowedImageUrl('HTTPS://NEMESIS.example:7443/a.png', PAGE), 'https://nemesis.example:7443/a.png');
  });

  it('blocks other hosts, ports and schemes of http(s)', () => {
    for (const url of [
      'https://attacker.example/a.png?data=secret',
      'http://attacker.example/a.png',
      'HtTpS://attacker.example/a.png',
      'https://nemesis.example/a.png', // another port
      'http://nemesis.example:7443/a.png', // another scheme
      'https://nemesis.example:7443.attacker.example/a.png',
      'https://nemesis.example:7443@attacker.example/a.png',
    ]) {
      assert.equal(allowedImageUrl(url, PAGE), null, url);
    }
  });

  it('blocks protocol-relative and backslash URLs, which name another host', () => {
    assert.equal(allowedImageUrl('//attacker.example/a.png', PAGE), null);
    assert.equal(allowedImageUrl('\\\\attacker.example/a.png', PAGE), null);
    assert.equal(allowedImageUrl('/\\attacker.example/a.png', PAGE), null);
  });

  it('reads leading whitespace and control characters as the browser does', () => {
    assert.equal(allowedImageUrl(' \t\n https://attacker.example/a.png', PAGE), null);
    assert.equal(allowedImageUrl('\u0000\u001fhttps://attacker.example/a.png', PAGE), null);
    assert.equal(allowedImageUrl('ht\ttps://attacker.example/a.png', PAGE), null);
    assert.equal(allowedImageUrl('  /a.png  ', PAGE), 'https://nemesis.example:7443/a.png');
  });

  it('blocks a URL with credentials, even of this origin', () => {
    assert.equal(allowedImageUrl('https://user:pass@nemesis.example:7443/a.png', PAGE), null);
    assert.equal(allowedImageUrl('https://user@nemesis.example:7443/a.png', PAGE), null);
  });

  it('blocks data:, blob:, javascript: and other schemes', () => {
    for (const url of [
      'data:image/png;base64,iVBORw0KGgo=',
      'DATA:image/svg+xml,<svg/>',
      'blob:https://nemesis.example:7443/1234',
      'javascript:alert(1)',
      ' JaVaScRiPt:alert(1)',
      'file:///etc/passwd',
      'ftp://nemesis.example/a.png',
    ]) {
      assert.equal(allowedImageUrl(url, PAGE), null, url);
    }
  });

  it('blocks empty, whitespace-only and non-string URLs, and anything without a page', () => {
    assert.equal(allowedImageUrl('', PAGE), null);
    assert.equal(allowedImageUrl(' \u0000 ', PAGE), null);
    assert.equal(allowedImageUrl(undefined, PAGE), null);
    assert.equal(allowedImageUrl('/a.png', null), null);
    assert.equal(allowedImageUrl('http://[bad', PAGE), null);
  });
});

describe('allowedLinkHref', () => {
  it('keeps http, https, mailto and relative links', () => {
    for (const href of ['https://example.com/x', 'HTTP://example.com', 'mailto:a@example.com', '/files/1', 'x.html', '#fn-1', '?q=1']) {
      assert.equal(allowedLinkHref(href), href);
    }
  });

  it('drops other schemes, however written', () => {
    for (const href of [
      'javascript:alert(1)',
      ' javascript:alert(1)',
      'java\tscript:alert(1)',
      '\u0001javascript:alert(1)',
      'JAVASCRIPT:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox',
      'blob:https://nemesis.example/1',
      'file:///etc/passwd',
      'irc://irc.example',
      '',
      '   ',
    ]) {
      assert.equal(allowedLinkHref(href), null, JSON.stringify(href));
    }
    assert.equal(allowedLinkHref(undefined), null);
  });
});

describe('isExternalLink', () => {
  it('is true only for an http(s) link of another origin', () => {
    assert.equal(isExternalLink('https://example.com/', PAGE), true);
    assert.equal(isExternalLink('//example.com/', PAGE), true);
    assert.equal(isExternalLink('https://nemesis.example:7443/files', PAGE), false);
    assert.equal(isExternalLink('/files', PAGE), false);
    assert.equal(isExternalLink('#fn-1', PAGE), false);
    assert.equal(isExternalLink('mailto:a@example.com', PAGE), false);
    assert.equal(isExternalLink(undefined, PAGE), false);
  });
});

describe('markdownUrlTransform', () => {
  /** @param {string} tagName */
  const node = (tagName) => ({ tagName, properties: /** @type {Record<string, unknown>} */ ({}) });

  it('drops a blocked image src and keeps the original for the placeholder', () => {
    const img = node('img');
    assert.equal(markdownUrlTransform('https://attacker.example/a.png', 'src', img), null);
    assert.equal(img.properties[BLOCKED_SRC], 'https://attacker.example/a.png');
  });

  it('fails closed outside a browser: with no page URL even a relative image is blocked', () => {
    // These unit tests run in Node, which has no `location` (SafeMarkdown.test.jsx covers the allowed case)
    assert.equal(globalThis.location, undefined);
    const img = node('img');
    assert.equal(markdownUrlTransform('/a.png', 'src', img), null);
    assert.equal(img.properties[BLOCKED_SRC], '/a.png');
  });

  it('filters link hrefs and drops every other URL attribute', () => {
    assert.equal(markdownUrlTransform('javascript:alert(1)', 'href', node('a')), null);
    assert.equal(markdownUrlTransform('https://example.com', 'href', node('a')), 'https://example.com');
    assert.equal(markdownUrlTransform('https://example.com/v.mp4', 'src', node('video')), null);
    assert.equal(markdownUrlTransform('https://example.com/q', 'cite', node('blockquote')), null);
  });
});
