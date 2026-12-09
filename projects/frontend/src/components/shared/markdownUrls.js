// Where rendered markdown may point. Much of the markdown Nemesis shows (finding summaries, markdown transforms, LLM
// reports, chat answers) was written by an AI model that may have read instructions planted in a collected file, so:
// - an image loads only from Nemesis itself: a relative URL, or an http(s) URL of this page's origin, without
//   credentials. Any other image (another host, a protocol-relative `//host/x`, data:, blob:, javascript:, ...) would be
//   fetched by the analyst's browser as soon as the text is shown: a beacon, and a channel for whatever the URL
//   carries. It is not loaded; SafeMarkdown shows it as a text placeholder with its alt text and URL.
// - a link keeps its href only for http:, https:, mailto: or a relative URL. Following a link is the reader's own act.
// URLs are read with the WHATWG URL parser, the rules the browser itself applies (leading and trailing spaces and
// control characters dropped, tabs and newlines removed, `\` read as `/`), so what is checked is what would be fetched.
// No imports, so it runs in any test.

const LINK_PROTOCOLS = new Set(['http:', 'https:', 'mailto:']);
// Resolves relative links for the protocol check only; never used as a link
const RELATIVE_BASE = 'https://relative.invalid/';
// What the URL parser strips from both ends of a URL
// eslint-disable-next-line no-control-regex -- C0 controls are exactly what is being stripped
const EDGE = /^[\u0000- ]+|[\u0000- ]+$/g;

/** The page's own URL, or null outside a browser (then no image is allowed). @returns {string | null} */
const pageUrl = () => globalThis.location?.href ?? null;

/**
 * The URL to load an image from, or null when it may not be loaded (see the top of this file).
 * @param {unknown} raw the image URL as the markdown wrote it
 * @param {string | null} [base] the page URL (default: the current page)
 * @returns {string | null} the resolved same-origin URL
 */
export function allowedImageUrl(raw, base = pageUrl()) {
  if (typeof raw !== 'string' || base === null || raw.replace(EDGE, '') === '') return null;
  let page;
  let url;
  try {
    page = new URL(base);
    url = new URL(raw, page);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (url.origin !== page.origin || url.username !== '' || url.password !== '') return null;
  return url.href;
}

/**
 * A link's href if it may be kept (http:, https:, mailto: or relative), else null.
 * @param {unknown} raw
 * @returns {string | null}
 */
export function allowedLinkHref(raw) {
  if (typeof raw !== 'string') return null;
  const href = raw.replace(EDGE, '');
  if (href === '') return null;
  try {
    return LINK_PROTOCOLS.has(new URL(href, RELATIVE_BASE).protocol) ? href : null;
  } catch {
    return null;
  }
}

/**
 * Whether HREF (an allowed link) leaves Nemesis: an http(s) URL of another origin, opened in a new tab.
 * @param {string | null | undefined} href
 * @param {string | null} [base] the page URL (default: the current page)
 */
export function isExternalLink(href, base = pageUrl()) {
  if (!href) return false;
  try {
    const url = new URL(href, base ?? RELATIVE_BASE);
    return (url.protocol === 'http:' || url.protocol === 'https:') && (base === null || url.origin !== new URL(base).origin);
  } catch {
    return false;
  }
}

/** The property a blocked image's original URL is kept in, for the placeholder (`data-blocked-src` on the element). */
export const BLOCKED_SRC = 'dataBlockedSrc';

/**
 * react-markdown's `urlTransform`, run on every URL attribute of the rendered elements: an image's src becomes its
 * allowed URL, or is dropped (its original kept in BLOCKED_SRC for the placeholder, so even a plain <img> renderer
 * fetches nothing); a link's href is kept only if allowed; every other URL attribute is dropped.
 * @param {string} value
 * @param {string} key
 * @param {{ tagName: string, properties: Record<string, unknown> }} node
 * @returns {string | null}
 */
export function markdownUrlTransform(value, key, node) {
  if (node.tagName === 'img' && key === 'src') {
    const allowed = allowedImageUrl(value);
    if (allowed === null) node.properties[BLOCKED_SRC] = value;
    return allowed;
  }
  if (node.tagName === 'a' && key === 'href') return allowedLinkHref(value);
  return null;
}
