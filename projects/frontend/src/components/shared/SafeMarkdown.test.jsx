// @vitest-environment jsdom
// Rendered markdown loads no external image (a text placeholder shows its alt text and URL instead), shows raw HTML as
// text, and keeps only safe links: through SafeMarkdown directly, MarkdownRenderer (reports, findings, transforms)
// and the chat's MessageBubble.
import assert from 'node:assert/strict';
import { render } from '@testing-library/react';
import { describe, it } from 'vitest';

import MessageBubble from '@/components/Chatbot/MessageBubble';

import MarkdownRenderer from './MarkdownRenderer';
import SafeMarkdown from './SafeMarkdown';

const ORIGIN = window.location.origin;

/** @param {string} markdown */
const renderMd = (markdown) => render(<SafeMarkdown>{markdown}</SafeMarkdown>).container;

/** @param {Element} container */
const placeholders = (container) => [...container.querySelectorAll('[data-blocked-image]')];

/**
 * Assert MARKDOWN renders no <img> and one placeholder showing ALT and URL as text.
 * @param {Element} container @param {string} alt @param {string} url
 */
const assertBlocked = (container, alt, url) => {
  assert.equal(container.querySelectorAll('img').length, 0, container.innerHTML);
  const [shown] = placeholders(container);
  assert.ok(shown, `no placeholder in ${container.innerHTML}`);
  assert.ok(shown.textContent?.includes(alt), shown.textContent ?? '');
  assert.ok(shown.textContent?.includes(url), shown.textContent ?? '');
  // Nothing in the placeholder can make a request
  assert.equal(shown.querySelectorAll('img, a, [style], [src], [href]').length, 0);
};

describe('SafeMarkdown images', () => {
  it('does not load an external https image: alt and URL show as text', () => {
    const url = 'https://attacker.example/a.png?data=secret';
    assertBlocked(renderMd(`before ![the alt](${url}) after`), 'the alt', url);
  });

  it('blocks http, protocol-relative and mixed-case-scheme images', () => {
    for (const url of ['http://attacker.example/a.png', '//attacker.example/a.png', 'HtTpS://attacker.example/a.png']) {
      assertBlocked(renderMd(`![x](${url})`), 'x', url);
    }
  });

  it('never loads from another host when the URL starts with whitespace or a control character', () => {
    // The markdown parser percent-encodes these (`%20https://...`), which leaves a harmless relative path of this
    // origin; markdownUrls.test.js checks the rule itself on raw URLs
    for (const md of ['![x](< https://attacker.example/a.png>)', '![x](&#9;https://attacker.example/a.png)', '![x](&#0;//attacker.example/a.png)']) {
      for (const img of renderMd(md).querySelectorAll('img')) {
        assert.equal(new URL(img.getAttribute('src') ?? '').origin, ORIGIN, md);
      }
    }
  });

  it('blocks a URL with credentials, even of this origin', () => {
    const url = `${ORIGIN.replace('://', '://user:pass@')}/a.png`;
    assertBlocked(renderMd(`![x](${url})`), 'x', url);
  });

  it('blocks data:, blob: and javascript: images', () => {
    for (const url of ['data:image/png;base64,iVBORw0KGgo=', `blob:${ORIGIN}/1234`, 'javascript:alert(1)']) {
      assertBlocked(renderMd(`![x](${url})`), 'x', url);
    }
  });

  it('loads a same-origin absolute URL and a relative URL', () => {
    const container = renderMd(`![one](${ORIGIN}/api/a.png) ![two](img/b.png)`);
    const imgs = [...container.querySelectorAll('img')];
    assert.deepEqual(imgs.map((i) => i.getAttribute('src')), [`${ORIGIN}/api/a.png`, new URL('img/b.png', window.location.href).href]);
    assert.deepEqual(imgs.map((i) => i.getAttribute('alt')), ['one', 'two']);
    assert.equal(placeholders(container).length, 0);
  });

  it('keeps a blocked image inside a link a text placeholder (the link itself stays)', () => {
    const url = 'https://attacker.example/badge.png';
    const container = renderMd(`[![badge](${url})](https://example.com/page)`);
    assertBlocked(container, 'badge', url);
    const link = container.querySelector('a');
    assert.equal(link?.getAttribute('href'), 'https://example.com/page');
    assert.ok(link?.querySelector('[data-blocked-image]'));
  });

  it('blocks a reference-style image and renders no definition', () => {
    const url = 'https://attacker.example/ref.png';
    const container = renderMd(`see ![logo][l]\n\n[l]: ${url} "a title"`);
    assertBlocked(container, 'logo', url);
    assert.equal(container.querySelectorAll('[title="a title"]').length, 0);
  });
});

describe('SafeMarkdown raw HTML and links', () => {
  it('shows raw HTML as text, never as elements', () => {
    const container = renderMd('<script>alert(1)</script>\n\n<img src="https://attacker.example/x.png">\n\n<iframe src="https://attacker.example"></iframe> <video src="https://attacker.example/v.mp4"></video>');
    assert.equal(container.querySelectorAll('script, img, iframe, video, audio, source, svg, style').length, 0);
    assert.ok(container.textContent?.includes('<script>alert(1)</script>'));
  });

  it('opens an external link in a new tab with noopener noreferrer', () => {
    const link = renderMd('[site](https://example.com/x "t")').querySelector('a');
    assert.equal(link?.getAttribute('href'), 'https://example.com/x');
    assert.equal(link?.getAttribute('rel'), 'noopener noreferrer');
    assert.equal(link?.getAttribute('target'), '_blank');
    assert.equal(link?.getAttribute('title'), 't');
  });

  it('keeps relative and mailto links in the same tab', () => {
    const links = [...renderMd('[a](/files/1) [b](mailto:a@example.com)').querySelectorAll('a')];
    assert.deepEqual(links.map((l) => l.getAttribute('href')), ['/files/1', 'mailto:a@example.com']);
    assert.deepEqual(links.map((l) => l.getAttribute('target')), [null, null]);
    assert.deepEqual(links.map((l) => l.getAttribute('rel')), ['noopener noreferrer', 'noopener noreferrer']);
  });

  it('drops javascript:, data: and other-scheme hrefs', () => {
    const links = [...renderMd('[a](javascript:alert(1)) [b](data:text/html,x) [c](vbscript:x) [d](irc://irc.example)').querySelectorAll('a')];
    assert.equal(links.length, 4);
    for (const link of links) assert.equal(link.getAttribute('href'), null);
  });
});

describe('every markdown call site goes through the shared rule', () => {
  const url = 'https://attacker.example/beacon.png';

  it('MarkdownRenderer (finding summaries, markdown transforms, LLM reports)', () => {
    const { container } = render(<MarkdownRenderer content={`| a |\n|---|\n| ![t](${url}) |\n\n[x](javascript:alert(1))`} />);
    assertBlocked(container, 't', url);
    assert.ok(container.querySelector('table'), 'GFM still on');
    assert.equal(container.querySelector('a')?.getAttribute('href'), null);
  });

  it('MarkdownRenderer allows an image of this origin', () => {
    const { container } = render(<MarkdownRenderer content="![ok](/a.png)" />);
    assert.equal(container.querySelector('img')?.getAttribute('src'), `${ORIGIN}/a.png`);
  });

  it('MessageBubble (chat answers)', () => {
    const { container } = render(
      <MessageBubble isStreaming={false} message={{ role: 'assistant', content: `answer ![chart](${url}) [l](https://example.com)` }} />,
    );
    assertBlocked(container, 'chart', url);
    const link = container.querySelector('a');
    assert.equal(link?.getAttribute('rel'), 'noopener noreferrer');
    assert.equal(link?.getAttribute('target'), '_blank');
  });

  it('MessageBubble shows a user message as plain text', () => {
    const { container } = render(<MessageBubble isStreaming={false} message={{ role: 'user', content: `![x](${url})` }} />);
    assert.equal(container.querySelectorAll('img, [data-blocked-image]').length, 0);
    assert.ok(container.textContent?.includes(url));
  });
});
