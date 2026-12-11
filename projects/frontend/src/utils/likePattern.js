// Helpers for putting user text into SQL LIKE / ILIKE patterns (`_like` / `_ilike` filters, Postgres
// functions that use LIKE, and SQLite `LIKE ... ESCAPE '\'`). Plain JS so it can be checked from node.
//
// Backslash is the escape character (the Postgres default), so `\`, `%` and `_` in user text are escaped
// and match literally. Only `*` is a wildcard for the user; it becomes `%`.

/** Escapes LIKE metacharacters so the text matches literally. @param {string} text */
export const escapeLike = (text) => String(text).replace(/[\\%_]/g, (c) => `\\${c}`);

/** User wildcard pattern ("*" = any run of characters) to a LIKE pattern. @param {string} pattern */
export const wildcardToLike = (pattern) => escapeLike(pattern).replace(/\*/g, '%');

/** Substring match: `%text%`, with LIKE metacharacters in the text escaped. @param {string} text */
export const containsLike = (text) => `%${escapeLike(text)}%`;

/**
 * Filter-box pattern: with a "*" the user's wildcards are used as typed; without one the text matches
 * anywhere (substring).
 * @param {string} text
 */
export const filterToLike = (text) => (String(text).includes('*') ? wildcardToLike(text) : containsLike(text));
