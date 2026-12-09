// Every place the app renders markdown goes through SafeMarkdown (directly, or through MarkdownRenderer), so the same
// image and link rules hold everywhere. ESLint enforces the import; this lists the call sites so a new one is noticed.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, it } from 'vitest';

const SRC = join(import.meta.dirname, '..', '..');

/** @returns {{ path: string, text: string }[]} every source file (not tests) */
const sources = () =>
  readdirSync(SRC, { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.(js|jsx|ts|tsx)$/.test(f) && !/\.test\.(js|jsx)$/.test(f))
    .map((f) => ({ path: relative(SRC, join(SRC, f)).split('\\').join('/'), text: readFileSync(join(SRC, f), 'utf8') }));

describe('markdown call sites', () => {
  const files = sources();

  it('imports react-markdown only in SafeMarkdown, and no rehype plugin anywhere', () => {
    // A JSDoc type import (`/** @import { Components } from 'react-markdown' */`) renders nothing and doesn't count
    const runtime = /^\s*(import|export)\b[^;]*?from ['"]react-markdown|import\(['"]react-markdown|require\(['"]react-markdown/m;
    const importers = files.filter((f) => runtime.test(f.text)).map((f) => f.path);
    assert.deepEqual(importers, ['components/shared/SafeMarkdown.jsx']);
    assert.deepEqual(files.filter((f) => /from ['"]rehype-/.test(f.text)).map((f) => f.path), []);
  });

  it('renders markdown in exactly these places, each through the shared renderer', () => {
    const users = files
      .filter((f) => /<(MarkdownRenderer|SafeMarkdown)\b/.test(f.text))
      .map((f) => f.path)
      .sort();
    assert.deepEqual(users, [
      'components/Chatbot/MessageBubble.jsx', // chat answers (SafeMarkdown)
      'components/FileViewer/FileViewer.jsx', // markdown transforms
      'components/Findings/FindingModal.jsx', // finding summaries and data
      'components/Reporting/SourceReportPage.jsx', // LLM source report
      'components/Reporting/SystemReportPage.jsx', // LLM system report
      'components/shared/MarkdownRenderer.jsx', // the GFM renderer the others use
    ]);
  });

  it('feeds both LLM reports to MarkdownRenderer', () => {
    for (const page of ['components/Reporting/SourceReportPage.jsx', 'components/Reporting/SystemReportPage.jsx']) {
      const text = files.find((f) => f.path === page)?.text ?? '';
      assert.match(text, /<MarkdownRenderer content=\{llmReport\.report_markdown\} \/>/, page);
      assert.match(text, /import MarkdownRenderer from '@\/components\/shared\/MarkdownRenderer'/, page);
    }
  });
});
