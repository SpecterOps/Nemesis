// The Monaco editors' theme and scrollbars. Monaco draws its own scrollbars, which the page's CSS doesn't reach, so
// its themes give them the thin grey thumb on a clear track every other scrollbar has (index.css: keep the colours
// in step). Every <Editor> takes `theme={editorTheme(isDark)}` and spreads EDITOR_SCROLLBAR into its scrollbar
// options; monacoSetup.js defines the themes. Kept apart from monacoSetup.js so it loads without Monaco (tests).

export const EDITOR_THEMES = /** @type {const} */ ({ light: 'nemesis-light', dark: 'nemesis-dark' });

/** The scrollbar colours: index.css's --scrollbar-thumb, a little stronger while hovered or dragged */
export const SCROLLBAR_COLORS = {
  light: {
    'scrollbarSlider.background': '#9ca3af99',
    'scrollbarSlider.hoverBackground': '#9ca3afcc',
    'scrollbarSlider.activeBackground': '#9ca3afff',
  },
  dark: {
    'scrollbarSlider.background': '#4b5563cc',
    'scrollbarSlider.hoverBackground': '#6b7280cc',
    'scrollbarSlider.activeBackground': '#6b7280ff',
  },
};

/** The size of the editors' scrollbars, as thin as the browser's */
export const EDITOR_SCROLLBAR = { verticalScrollbarSize: 8, horizontalScrollbarSize: 8, useShadows: false };

/** @param {boolean} isDark */
export const editorTheme = (isDark) => (isDark ? EDITOR_THEMES.dark : EDITOR_THEMES.light);
