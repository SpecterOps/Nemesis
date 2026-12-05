// The operations tools (Grafana, Jaeger, RabbitMQ, LiteLLM, Phoenix, Hasura's console) sit behind a sign-in the proxy asks
// web-api about for every request. A browser can't add the session token to a navigation, so the /operations page
// first asks web-api for a cookie (POST /api/auth/operations), sent only to the tools' paths, then opens the tool.
// The proxy also sends a browser that arrives at a tool without the cookie to /operations?next=<the tool's URL>.

/** The tools' paths at the proxy; keep in step with PATHS in projects/web_api/web_api/auth/operations.py. */
export const OPERATIONS_PATHS = ['/grafana', '/hasura', '/jaeger', '/llm', '/phoenix', '/rabbitmq'];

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

/** The link that opens TOOL (a path under one of the tools) through the /operations page. */
export function operationsLink(tool) {
  return `/operations?next=${encodeURIComponent(tool)}`;
}
