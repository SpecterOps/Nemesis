// Self-hosted Monaco for @monaco-editor/react (no CDN): imported for its side effect by every component that
// renders an editor, so Monaco (several MB) loads with the first page that shows one instead of at startup.
// ES module order guarantees this runs before any of those components' <Editor> mounts.
import loader from '@monaco-editor/loader';
import * as monaco from 'monaco-editor';
import EditorWorker from 'monaco-editor/esm/vs/editor/editor.worker?worker';
import JsonWorker from 'monaco-editor/esm/vs/language/json/json.worker?worker';
import CssWorker from 'monaco-editor/esm/vs/language/css/css.worker?worker';
import HtmlWorker from 'monaco-editor/esm/vs/language/html/html.worker?worker';
import TypeScriptWorker from 'monaco-editor/esm/vs/language/typescript/ts.worker?worker';

import { EDITOR_THEMES, SCROLLBAR_COLORS } from './editorTheme';

self.MonacoEnvironment = {
  /**
   * @param {string} _moduleId
   * @param {string} label
   */
  getWorker(_moduleId, label) {
    switch (label) {
      case 'json':
        return new JsonWorker();
      case 'css':
      case 'scss':
      case 'less':
        return new CssWorker();
      case 'html':
      case 'handlebars':
      case 'razor':
        return new HtmlWorker();
      case 'typescript':
      case 'javascript':
        return new TypeScriptWorker();
      default:
        return new EditorWorker();
    }
  },
};

loader.config({ monaco });

// The themes every editor uses (editorTheme.js): Monaco's own, with the page's scrollbar colours
monaco.editor.defineTheme(EDITOR_THEMES.light, { base: 'vs', inherit: true, rules: [], colors: SCROLLBAR_COLORS.light });
monaco.editor.defineTheme(EDITOR_THEMES.dark, { base: 'vs-dark', inherit: true, rules: [], colors: SCROLLBAR_COLORS.dark });
