// JSON parsing and pretty-printing that never changes a number.
//
// JSON.parse turns every number into a JS double, so integers above 2^53 (FILETIMEs, LUIDs, inode numbers, IDs) are
// rounded, and 1.0 / 1e2 change their spelling: a pretty-printed view would show values that aren't in the data
// (audit #179). parseLossless keeps any number token that a double can't reproduce exactly as a LosslessNumber
// holding its original text; stringifyLossless prints like JSON.stringify(value, null, indent) and writes those
// tokens back verbatim.

export class LosslessNumber {
  /** @param {string} text the number exactly as written in the JSON */
  constructor(text) {
    this.text = text;
  }

  toString() {
    return this.text;
  }
}

const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
// Number spellings JSON.parse + JSON.stringify can change: 16+ significant digits, exponents, trailing zero decimals, -0
const MAY_CHANGE = /\d[\d.]{15,}|[eE][+-]?\d|\.\d*0(?!\d)|-0(?![.\d])/;
const STRING = /"(?:[^"\\]|\\.)*"/g;

/**
 * Whether the text has a number JSON.parse would change (string contents are ignored).
 * @param {string} text
 */
function mayChange(text) {
  return MAY_CHANGE.test(text.replace(STRING, '""'));
}
const WHITESPACE = /[ \t\n\r]*/y;
// Arrays/objects nested deeper than this are refused with a SyntaxError (deeper would overflow the stack); prettyJson
// then shows the raw text
const MAX_DEPTH = 1000;

/**
 * Parse JSON text like JSON.parse, but numbers a double can't hold exactly stay LosslessNumber.
 * @param {string} text
 * @returns {any}
 * @throws {SyntaxError} on invalid JSON
 */
export function parseLossless(text) {
  // Fast path: with no number a double could alter, JSON.parse is exact
  if (!mayChange(text)) return JSON.parse(text);
  let pos = 0;

  /** @type {(what: string) => never} */
  const fail = (what) => {
    throw new SyntaxError(`${what} at position ${pos}`);
  };
  const skipWhitespace = () => {
    WHITESPACE.lastIndex = pos;
    WHITESPACE.exec(text);
    pos = WHITESPACE.lastIndex;
  };

  /** @returns {string} */
  const parseString = () => {
    let end = pos + 1;
    let escaped = false;
    while (end < text.length) {
      const c = text.charCodeAt(end);
      if (c === 0x5c) {
        escaped = true;
        end += 2;
      } else if (c === 0x22) break;
      else if (c < 0x20) fail('Control character in string');
      else end += 1;
    }
    if (end >= text.length) fail('Unterminated string');
    // JSON.parse decodes the escapes exactly; a string without any is its own text
    const value = escaped ? JSON.parse(text.slice(pos, end + 1)) : text.slice(pos + 1, end);
    pos = end + 1;
    return value;
  };

  const parseNumber = () => {
    NUMBER.lastIndex = pos;
    const match = NUMBER.exec(text);
    if (!match) fail('Unexpected character');
    pos = NUMBER.lastIndex;
    const token = match[0];
    const value = Number(token);
    return JSON.stringify(value) === token ? value : new LosslessNumber(token);
  };

  /**
   * @param {number} depth
   * @returns {unknown}
   */
  const parseValue = (depth) => {
    if (depth > MAX_DEPTH) fail('Nesting too deep');
    skipWhitespace();
    const c = text[pos];
    if (c === '{') {
      pos += 1;
      /** @type {Record<string, unknown>} */
      const obj = {};
      skipWhitespace();
      if (text[pos] === '}') {
        pos += 1;
        return obj;
      }
      for (;;) {
        skipWhitespace();
        if (text[pos] !== '"') fail('Expected a property name');
        const key = parseString();
        skipWhitespace();
        if (text[pos] !== ':') fail("Expected ':'");
        pos += 1;
        const value = parseValue(depth + 1);
        if (key === '__proto__') {
          // An ordinary property, as with JSON.parse (assignment would set the prototype)
          Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });
        } else {
          obj[key] = value;
        }
        skipWhitespace();
        if (text[pos] === ',') pos += 1;
        else if (text[pos] === '}') {
          pos += 1;
          return obj;
        } else fail("Expected ',' or '}'");
      }
    }
    if (c === '[') {
      pos += 1;
      /** @type {unknown[]} */
      const arr = [];
      skipWhitespace();
      if (text[pos] === ']') {
        pos += 1;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(depth + 1));
        skipWhitespace();
        if (text[pos] === ',') pos += 1;
        else if (text[pos] === ']') {
          pos += 1;
          return arr;
        } else fail("Expected ',' or ']'");
      }
    }
    if (c === '"') return parseString();
    if (text.startsWith('true', pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith('null', pos)) {
      pos += 4;
      return null;
    }
    return parseNumber();
  };

  const value = parseValue(0);
  skipWhitespace();
  if (pos !== text.length) fail('Unexpected data after JSON');
  return value;
}

/**
 * Format a value like JSON.stringify(value, null, indent), writing LosslessNumber tokens verbatim.
 * @param {any} value
 * @param {number} [indent]
 * @returns {string}
 */
export function stringifyLossless(value, indent = 2) {
  const pad = ' '.repeat(indent);
  /**
   * @param {unknown} v
   * @param {number} depth
   * @returns {string}
   */
  const write = (v, depth) => {
    if (v instanceof LosslessNumber) return v.text;
    if (v === null || typeof v !== 'object') {
      const s = JSON.stringify(v);
      return s === undefined ? 'null' : s;
    }
    if ('toJSON' in v && typeof v.toJSON === 'function') return write(v.toJSON(), depth);
    const inner = pad.repeat(depth + 1);
    const outer = pad.repeat(depth);
    if (Array.isArray(v)) {
      if (v.length === 0) return '[]';
      return `[\n${v.map((item) => inner + write(item, depth + 1)).join(',\n')}\n${outer}]`;
    }
    const obj = /** @type {Record<string, unknown>} */ (v);
    const entries = Object.keys(obj)
      .filter((k) => obj[k] !== undefined && typeof obj[k] !== 'function')
      .map((k) => `${inner}${JSON.stringify(k)}: ${write(obj[k], depth + 1)}`);
    if (entries.length === 0) return '{}';
    return `{\n${entries.join(',\n')}\n${outer}}`;
  };
  return write(value, 0);
}

/**
 * Pretty-print JSON text without changing any value; text that isn't JSON comes back unchanged.
 * @param {string} text
 * @returns {string}
 */
export function prettyJson(text) {
  try {
    if (!mayChange(text)) return JSON.stringify(JSON.parse(text), null, 2);
    return stringifyLossless(parseLossless(text), 2);
  } catch {
    return text;
  }
}
