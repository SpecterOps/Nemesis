// Every scrollbar looks like the navigation's: index.css styles them all, and the Monaco editors, which draw their
// own, use the matching theme (utils/editorTheme.js). This keeps new code from styling one differently.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, it } from 'vitest';

const SRC = import.meta.dirname;

/** @param {string} dir @returns {string[]} */
const sources = (dir) =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return /\.(jsx?|tsx?|css)$/.test(name) && !/\.test\.[jt]sx?$/.test(name) ? [path] : [];
  });

const FILES = sources(SRC).map((path) => ({ path: relative(SRC, path), text: readFileSync(path, 'utf8') }));

// Where scrollbars may be styled: the global rule, and the editors' theme
const STYLES_SCROLLBARS = new Set(['index.css', 'utils/editorTheme.js', 'utils/monacoSetup.js']);
const SCROLLBAR_STYLE =
  /scrollbar-(width|color|gutter)|::-webkit-scrollbar|scrollbar(Width|Color)\b|\bscrollbar-(thin|none|hide|thumb|track)|scrollbarSlider/;

describe('scrollbars', () => {
  it('are styled only by the global rule and the editor theme', () => {
    const offenders = FILES.filter((f) => !STYLES_SCROLLBARS.has(f.path) && SCROLLBAR_STYLE.test(f.text)).map((f) => f.path);
    assert.deepEqual(offenders, []);
  });

  it('every Monaco editor uses the theme whose scrollbars match', () => {
    const editors = FILES.filter((f) => /from ['"]@monaco-editor\/react['"]/.test(f.text));
    assert.ok(editors.length > 0);
    for (const { path, text } of editors) {
      const uses = text.match(/<(Diff)?Editor\b/g)?.length ?? 0;
      assert.equal(text.match(/theme=\{editorTheme\(/g)?.length ?? 0, uses, `${path}: theme={editorTheme(isDark)}`);
      assert.equal(text.match(/\bEDITOR_SCROLLBAR\b/g)?.length ?? 0, uses + 1, `${path}: scrollbar options from EDITOR_SCROLLBAR`);
    }
  });
});
