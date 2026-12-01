import { useTheme } from '@/components/ThemeProvider';
import Editor from "@monaco-editor/react";
import { useEffect, useRef, useState } from 'react';
import { StatusButton, StatusSelect } from './StatusBar';

const LoadingComponent = () => (
  <div className="flex items-center justify-center h-full bg-white dark:bg-gray-800 text-gray-900 dark:text-gray-100 transition-colors">
    <div className="flex flex-col items-center space-y-4">
      <div className="animate-spin h-8 w-8 border-4 border-blue-500 dark:border-blue-400 rounded-full border-t-transparent"></div>
      <span>Loading editor...</span>
    </div>
  </div>
);

/**
 * Read-only Monaco editor that fills its parent, with a VS Code-style status bar at the bottom: cursor
 * position and line count on the left; `statusItems` (e.g. the text encoding), word wrap, language and, for
 * truncated content, "load full file" on the right.
 * @param {{content: string, language: string, onLanguageChange: (lang: string) => void, showLanguageSelect?: boolean,
 *   isTruncated?: boolean, onShowFullContent?: (() => void) | null, isLoadingFullContent?: boolean,
 *   statusItems?: any}} props
 */
const MonacoContentViewer = ({
  content, language, onLanguageChange, showLanguageSelect = true, isTruncated = false, onShowFullContent = null,
  isLoadingFullContent = false, statusItems = null,
}) => {
  const { isDark } = useTheme();
  const editorRef = useRef(null);
  const mountCleanupRef = useRef(null);
  const [wordWrapEnabled, setWordWrapEnabled] = useState(false);
  const [cursor, setCursor] = useState({ line: 1, column: 1 });
  const [lineCount, setLineCount] = useState(/** @type {number | null} */ (null));
  // Language picked in the status bar; viewers that pass a fixed language (transform tabs) still follow it.
  // A new language from the owner (another file) replaces the pick.
  const [pickedLanguage, setPickedLanguage] = useState(/** @type {string | null} */ (null));
  const [ownerLanguage, setOwnerLanguage] = useState(language);
  if (ownerLanguage !== language) {
    setOwnerLanguage(language);
    setPickedLanguage(null);
  }
  const effectiveLanguage = pickedLanguage ?? language;

  const availableLanguages = [
    'plaintext', 'abap', 'apex', 'azcli', 'bat', 'bicep', 'cameligo', 'clojure', 'coffeescript',
    'c', 'cpp', 'csharp', 'css', 'cypher', 'dart', 'dockerfile', 'elixir', 'flow9',
    'fsharp', 'go', 'graphql', 'handlebars', 'hcl', 'html', 'ini', 'java', 'javascript',
    'julia', 'kotlin', 'less', 'lexon', 'liquid', 'lua', 'm3', 'markdown', 'mdx',
    'mips', 'msdax', 'mysql', 'objective-c', 'pascal', 'pascaligo', 'perl', 'php',
    'pla', 'powerquery', 'powershell', 'proto', 'pug', 'python', 'qsharp', 'r',
    'razor', 'redis', 'redshift', 'restructuredtext', 'ruby', 'rust', 'sb', 'scala',
    'scheme', 'scss', 'shell', 'sol', 'sparql', 'sql', 'st', 'swift', 'systemverilog',
    'tcl', 'twig', 'typescript', 'vb', 'verilog', 'xml', 'yaml'
  ].sort();

  // Force layout updates when content changes
  useEffect(() => {
    if (editorRef.current) {
      // Small delay to ensure content is loaded before resizing
      setTimeout(() => {
        editorRef.current.layout();
      }, 100);
    }
  }, [content]);

  // Update word wrap setting when toggled
  useEffect(() => {
    if (editorRef.current) {
      editorRef.current.updateOptions({
        wordWrap: wordWrapEnabled ? 'on' : 'off'
      });
    }
  }, [wordWrapEnabled]);

  // Force layout updates when the component is visible
  useEffect(() => {
    // Create MutationObserver to detect visibility changes
    if (typeof MutationObserver !== 'undefined' && editorRef.current) {
      const observer = new MutationObserver(() => {
        if (editorRef.current) {
          editorRef.current.layout();
        }
      });

      // Start observing the editor's parent elements for attribute changes
      const editorElement = editorRef.current.getDomNode()?.parentElement;
      if (editorElement) {
        observer.observe(editorElement.parentElement, {
          attributes: true,
          childList: false,
          subtree: false
        });
      }

      return () => observer.disconnect();
    }
  }, []);

  // Remove the resize listener/observer registered in onMount when the viewer unmounts
  useEffect(() => () => mountCleanupRef.current?.(), []);

  return (
    // Fills its parent's height (the file viewer's tab frame, a ZIP explorer pane)
    <div className="h-full flex flex-col rounded-lg overflow-hidden border dark:border-gray-700 transition-colors">
      <div className="relative flex-1 min-h-0">
        {isLoadingFullContent && (
          <div className="absolute inset-0 z-20 flex items-center justify-center bg-white/60 dark:bg-gray-900/60 backdrop-blur-sm">
            <div className="flex flex-col items-center space-y-3">
              <div className="animate-spin h-8 w-8 border-4 border-blue-500 dark:border-blue-400 rounded-full border-t-transparent"></div>
              <span className="text-sm text-gray-700 dark:text-gray-300">Loading full file...</span>
            </div>
          </div>
        )}
        <Editor
          height="100%"
          language={effectiveLanguage}
          value={content}
          theme={isDark ? "vs-dark" : "light"}
          loading={<LoadingComponent />}
          options={{
            readOnly: true,
            minimap: { enabled: true },
            scrollBeyondLastLine: true, // Changed to true to allow scrolling past the last line
            wordWrap: wordWrapEnabled ? 'on' : 'off',
            lineNumbers: 'on',
            folding: true,
            fontSize: 14,
            ...(isDark && {
              backgroundColor: { regular: '#1a1a1a' },
              lineHighlightBackground: '#2a2a2a',
              scrollbarSliderBackground: '#404040',
              scrollbarSliderHoverBackground: '#505050',
              scrollbarSliderActiveBackground: '#606060'
            })
          }}
          onMount={(editor) => {
            // Store editor reference
            editorRef.current = editor;

            // Status bar: cursor position and line count
            const cursorSub = editor.onDidChangeCursorPosition((e) => {
              setCursor({ line: e.position.lineNumber, column: e.position.column });
            });
            setLineCount(editor.getModel()?.getLineCount() ?? null);
            const modelSub = editor.onDidChangeModelContent(() => setLineCount(editor.getModel()?.getLineCount() ?? null));
            const disposeStatus = () => { cursorSub.dispose(); modelSub.dispose(); };

            // Initial layout
            setTimeout(() => editor.layout(), 100);

            // Create proper resize handler function for consistent reference
            const handleResize = () => {
              editor.layout();
            };

            // Add event listener for window resize
            window.addEventListener('resize', handleResize);

            // Create an observer for parent element size changes
            if (typeof ResizeObserver !== 'undefined') {
              const resizeObserver = new ResizeObserver(() => {
                editor.layout();
              });

              // Observe the parent container for size changes
              const container = editor.getDomNode()?.parentElement;
              if (container) {
                resizeObserver.observe(container);

                // Also observe parent's parent for tab changes
                if (container.parentElement) {
                  resizeObserver.observe(container.parentElement);
                }
              }

              // Cleanup (onMount's return value is ignored by @monaco-editor/react, so run it on unmount)
              mountCleanupRef.current = () => {
                window.removeEventListener('resize', handleResize);
                resizeObserver.disconnect();
                disposeStatus();
              };
            } else {
              // Fallback for browsers without ResizeObserver
              mountCleanupRef.current = () => {
                window.removeEventListener('resize', handleResize);
                disposeStatus();
              };
            }
          }}
        />
      </div>

      {/* Status bar */}
      <div className="h-6 shrink-0 flex items-stretch justify-between border-t dark:border-gray-700 bg-gray-100 dark:bg-gray-800 text-xs text-gray-600 dark:text-gray-400 select-none">
        <div className="flex items-center gap-3 px-2 min-w-0">
          <span aria-live="off">Ln {cursor.line}, Col {cursor.column}</span>
          {lineCount !== null && <span>{lineCount.toLocaleString()} lines</span>}
          {isTruncated && <span className="text-amber-700 dark:text-amber-400 truncate">Showing the first 10 MB</span>}
        </div>
        <div className="flex items-stretch min-w-0">
          {isTruncated && onShowFullContent && (
            <StatusButton
              onClick={onShowFullContent}
              disabled={isLoadingFullContent}
              title="Content is truncated to 10 MB for performance. Loading the full file may freeze or crash the UI for very large files."
            >
              {isLoadingFullContent ? 'Loading full file…' : 'Load full file'}
            </StatusButton>
          )}
          {statusItems}
          <StatusButton
            onClick={() => setWordWrapEnabled(v => !v)}
            pressed={wordWrapEnabled}
            title="Toggle word wrap"
          >
            Wrap: {wordWrapEnabled ? 'On' : 'Off'}
          </StatusButton>
          {showLanguageSelect ? (
            <StatusSelect
              label="Language"
              title="Syntax highlighting language"
              value={effectiveLanguage}
              options={availableLanguages.includes(effectiveLanguage) || !effectiveLanguage
                ? availableLanguages.map(l => ({ value: l, label: l }))
                : [{ value: effectiveLanguage, label: effectiveLanguage }, ...availableLanguages.map(l => ({ value: l, label: l }))]}
              onChange={(lang) => { setPickedLanguage(lang); onLanguageChange(lang); }}
            />
          ) : (
            effectiveLanguage && <span className="px-2 inline-flex items-center">{effectiveLanguage}</span>
          )}
        </div>
      </div>
    </div>
  );
};

export default MonacoContentViewer;