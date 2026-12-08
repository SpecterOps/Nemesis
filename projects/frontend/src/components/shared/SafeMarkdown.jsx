// The one place the app renders markdown (react-markdown may be imported nowhere else: eslint.config.js). Every
// renderer gets the same rules (markdownUrls.js): no raw HTML (it shows as text), images only from Nemesis itself
// (any other is a text placeholder that loads nothing), links only to http:, https:, mailto: or relative URLs, opened
// with rel="noopener noreferrer" (and in a new tab when they leave Nemesis). Callers style the other elements.
import { ImageOff } from 'lucide-react';
import { useMemo } from 'react';
import ReactMarkdown from 'react-markdown';

import { oneLine } from '@/components/McpActions/actionModel.js';

import { isExternalLink, markdownUrlTransform } from './markdownUrls.js';

/** @import { Components, Options } from 'react-markdown' */

const BLOCKED_ATTRIBUTE = 'data-blocked-src';

/**
 * An image that may not load: its alt text and URL as text, with no request made.
 * @param {{ alt?: string, url: string }} props
 */
export const BlockedImage = ({ alt, url }) => (
  <span
    data-blocked-image=""
    title="Not loaded: markdown images load only from Nemesis itself"
    className="inline-flex flex-wrap items-baseline gap-x-1 max-w-full rounded border border-dashed border-amber-400 dark:border-amber-600 bg-amber-50 dark:bg-amber-900/20 px-1.5 py-0.5 text-xs not-italic text-amber-900 dark:text-amber-200"
  >
    <ImageOff className="w-3.5 h-3.5 self-center flex-shrink-0" aria-hidden="true" />
    <span className="font-medium">External image not loaded{alt ? `: ${oneLine(alt, 200)}` : ''}</span>
    {url && <code className="font-mono break-all">{oneLine(url, 500)}</code>}
  </span>
);

/** @type {NonNullable<Components['img']>} */
const SafeImage = (props) => {
  const { alt, src, title } = props;
  const blocked = /** @type {Record<string, unknown>} */ (props)[BLOCKED_ATTRIBUTE];
  // The URL transform has already resolved src to a same-origin URL, or dropped it
  if (typeof src !== 'string' || src === '' || blocked !== undefined) {
    return <BlockedImage alt={alt} url={typeof blocked === 'string' ? blocked : ''} />;
  }
  return <img src={src} alt={alt ?? ''} title={title} className="max-w-full" />;
};

/** @type {NonNullable<Components['a']>} */
const SafeLink = (props) => {
  const rest = { ...props };
  delete rest.node;
  const external = isExternalLink(props.href);
  return (
    <a
      {...rest}
      rel="noopener noreferrer"
      target={external ? '_blank' : undefined}
      className="text-blue-600 dark:text-blue-400 hover:underline"
    >
      {props.children}
    </a>
  );
};

/**
 * Markdown rendered under the app's rules. COMPONENTS style the elements (`a` and `img` are always the safe ones);
 * keep the object at module level, so react-markdown doesn't remount the document on each render.
 * @param {{ children: string | null | undefined, components?: Components, remarkPlugins?: Options['remarkPlugins'] }} props
 */
const SafeMarkdown = ({ children, components, remarkPlugins }) => {
  const merged = useMemo(() => ({ ...components, a: SafeLink, img: SafeImage }), [components]);
  return (
    <ReactMarkdown remarkPlugins={remarkPlugins} components={merged} urlTransform={markdownUrlTransform}>
      {children}
    </ReactMarkdown>
  );
};

export default SafeMarkdown;
