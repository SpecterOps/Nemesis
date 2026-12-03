// Remembers whether the element that has focus got it from the keyboard (Tab, arrow keys, or focus moved by a
// key-triggered action) or from a pointer (mouse/touch click). The browser's :focus-visible can't answer that at
// key time: Chrome turns it on for whatever is focused as soon as any key is pressed, including a button that was
// clicked a moment ago. Page shortcuts use this so a clicked button or tab doesn't swallow them, while a control the
// user reached with the keyboard keeps its own keys.

let lastInteraction = /** @type {'keyboard' | 'pointer'} */ ('pointer');
let keyboardFocused = /** @type {EventTarget | null} */ (null);

if (typeof document !== 'undefined') {
  // Capture phase: runs before the focus change a key or click causes
  document.addEventListener('keydown', () => { lastInteraction = 'keyboard'; }, true);
  document.addEventListener('pointerdown', () => { lastInteraction = 'pointer'; }, true);
  document.addEventListener('focusin', (e) => { keyboardFocused = lastInteraction === 'keyboard' ? e.target : null; }, true);
}

/** The element that received focus from the keyboard, if the current focus came that way. */
export const keyboardFocusedElement = () => keyboardFocused;
