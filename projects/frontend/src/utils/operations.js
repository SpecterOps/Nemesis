// The operations tools (Grafana, RabbitMQ, LiteLLM, Phoenix, Hasura's console) sit behind a sign-in the proxy asks
// web-api about for every request. A browser can't add the session token to a navigation, so the /operations page
// first asks web-api for a cookie (POST /api/auth/operations), sent only to the tools' paths, then opens the tool.
// The proxy also sends a browser that arrives at a tool without the cookie to /operations?next=<the tool's URL>.

/** The tools' paths at the proxy; keep in step with PATHS in projects/web_api/web_api/auth/operations.py. */
export const OPERATIONS_PATHS = ['/grafana', '/hasura', '/llm', '/phoenix', '/rabbitmq'];

/** @type {Record<string, string>} */
const TOOL_NAMES = { '/grafana': 'Grafana', '/hasura': 'Hasura', '/llm': 'LiteLLM', '/phoenix': 'Phoenix', '/rabbitmq': 'RabbitMQ' };

/**
 * The name of the tool a path (accepted by toolPath) leads to.
 * @param {string} path
 */
export function toolName(path) {
  const base = OPERATIONS_PATHS.find((p) => path === p || path.startsWith(`${p}/`) || path.startsWith(`${p}?`) || path.startsWith(`${p}#`));
  return base ? TOOL_NAMES[base] : 'the tool';
}

/**
 * NEXT when it is a path under one of the tools, else null: /operations only ever sends the browser there.
 * @param {string | null | undefined} next
 */
export function toolPath(next) {
  if (typeof next !== 'string' || !next.startsWith('/') || next.startsWith('//') || next.includes('\\')) return null;
  let path;
  try {
    path = new URL(next, 'https://nemesis.invalid').pathname;
  } catch {
    return null;
  }
  return OPERATIONS_PATHS.some((p) => path === p || path.startsWith(`${p}/`)) ? next : null;
}

/**
 * The link that opens TOOL (a path under one of the tools) through the /operations page.
 * @param {string} tool
 */
export function operationsLink(tool) {
  return `/operations?next=${encodeURIComponent(tool)}`;
}

/**
 * Whether /operations may open the tool without a click: only when the page was reached from Nemesis itself (the
 * Help page's links, or the proxy redirecting a navigation that started here). A link on another site must not sign
 * the browser in to the tools and open them on its own: the user confirms with a click instead.
 * @param {string} referrer document.referrer
 * @param {string} origin this page's origin
 */
export function cameFromNemesis(referrer, origin) {
  if (!referrer || !origin) return false;
  try {
    return new URL(referrer).origin === origin;
  } catch {
    return false;
  }
}
