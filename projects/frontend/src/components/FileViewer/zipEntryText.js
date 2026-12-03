// Text of a ZIP Explorer entry: large entries (a big decompilation's .c or .asm) open on their first 10 MB, like the
// file and transform tabs, and can be loaded in full up to ZIP_MAX_TEXT_BYTES.

export const ZIP_PREVIEW_BYTES = 10 * 1024 * 1024;
// Beyond this an entry stays a preview: a browser tab can't reliably hold much more as editor text
export const ZIP_MAX_TEXT_BYTES = 256 * 1024 * 1024;

/**
 * Where to cut `bytes` at or before `limit` without splitting a UTF-8 character.
 * @param {Uint8Array} bytes
 * @param {number} limit
 */
export function utf8Boundary(bytes, limit) {
  if (limit >= bytes.length) return bytes.length;
  let end = limit;
  // Back off continuation bytes (10xxxxxx, at most 3) to the start of the character at the cut
  while (end > 0 && limit - end < 3 && (bytes[end] & 0xc0) === 0x80) end -= 1;
  return end;
}

/**
 * The entry's text: all of it when `full` (or small), else its first ZIP_PREVIEW_BYTES.
 * @param {Uint8Array} bytes
 * @param {boolean} full
 * @returns {{text: string, truncated: boolean, canLoadFull: boolean}}
 */
export function entryText(bytes, full = false) {
  const canLoadFull = bytes.length <= ZIP_MAX_TEXT_BYTES;
  const wanted = full && canLoadFull ? bytes.length : ZIP_PREVIEW_BYTES;
  const end = utf8Boundary(bytes, wanted);
  return {
    text: new TextDecoder('utf-8').decode(bytes.subarray(0, end)),
    truncated: end < bytes.length,
    canLoadFull,
  };
}
