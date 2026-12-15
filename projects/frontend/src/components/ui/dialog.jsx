// src/components/ui/dialog.jsx
import { useEffect } from 'react';
import { createPortal } from 'react-dom';

const WIDTHS = { md: 'w-96', wide: 'w-[34rem] max-w-full', lg: 'w-[44rem] max-w-full', xl: 'w-[72rem] max-w-full' };

// The open dialogs, the one on top last: Escape closes that one only (a confirmation over a form, not both)
/** @type {object[]} */
const stack = [];

/** @param {{ open: boolean, onOpenChange: (open: boolean) => void, size?: keyof typeof WIDTHS, children?: import('react').ReactNode }} props */
const Dialog = ({ open, onOpenChange, size = 'md', children }) => {
  // Escape closes the dialog wherever the focus is (a button that was disabled mid-request loses it to the page)
  useEffect(() => {
    if (!open) return undefined;
    const me = {};
    stack.push(me);
    /** @param {KeyboardEvent} e */
    const onKey = (e) => {
      if (e.key === 'Escape' && stack.at(-1) === me) onOpenChange(false);
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      stack.splice(stack.indexOf(me), 1);
    };
  }, [open, onOpenChange]);

  if (!open) return null;

  // On the page itself, above the navigation (z-[60]); near the top rather than centred, so it is in view on a phone
  // showing the desktop layout, where the middle of the page is far down. A dialog taller than the window scrolls.
  return createPortal(
    // Backdrop: clicking outside the panel closes the dialog
    <div
      role="presentation"
      className="fixed inset-0 bg-black bg-opacity-50 flex items-start justify-center overflow-y-auto py-[8vh] z-[100]"
      onClick={e => {
        if (e.target === e.currentTarget) onOpenChange(false);
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        className={`bg-white dark:bg-gray-800 rounded-lg p-6 mx-4 shadow-xl ${WIDTHS[size]}`}
      >
        {children}
      </div>
    </div>,
    document.body,
  );
};

export default Dialog;
