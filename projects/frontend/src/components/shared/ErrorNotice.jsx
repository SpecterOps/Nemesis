import { AlertCircle, AlertTriangle, X } from 'lucide-react';
import { useId, useState } from 'react';

/** The look of an action in a notice (pass them as children): a small link-like button. */
export const noticeActionClass =
  'font-medium underline underline-offset-2 decoration-current/40 hover:decoration-current disabled:opacity-60';

const TONES = {
  error: {
    box: 'border-red-200 bg-red-50 text-red-800 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200',
    icon: 'text-red-500 dark:text-red-400',
    pre: 'bg-white/70 dark:bg-black/30',
  },
  warning: {
    box: 'border-yellow-200 bg-yellow-50 text-yellow-800 dark:border-yellow-800/70 dark:bg-yellow-900/20 dark:text-yellow-200',
    icon: 'text-yellow-500 dark:text-yellow-400',
    pre: 'bg-white/70 dark:bg-black/30',
  },
};

/**
 * A failure shown in place: what went wrong in plain words, and the underlying error (a service's answer, an
 * exception) behind a Details link for whoever needs to report or debug it. Build the props with reportFailure
 * (utils/failure.js), which also logs the error.
 * - inline (default): a compact box next to the control that failed, as wide as its text
 * - banner: a full-width box for a page or section that couldn't load or act
 * - warning: a banner in yellow, for a part of a page that couldn't load while the rest still shows
 * - field: a line of text under a form field ("The passwords differ.")
 * Children are actions on the failure, shown with Details (style them with noticeActionClass). With onDismiss, a ×
 * hides it: for a failure that can outlive its cause (a download, a job recorded on the file).
 * @param {{ message: string, details?: string | null, variant?: 'inline' | 'banner' | 'warning' | 'field',
 *   className?: string, onDismiss?: () => void, children?: import('react').ReactNode }} props
 */
const ErrorNotice = ({ message, details, variant = 'inline', className = '', onDismiss, children }) => {
  const [open, setOpen] = useState(false);
  const detailsId = useId();

  if (variant === 'field') {
    return (
      <p role="alert" className={`text-sm text-red-600 dark:text-red-400 ${className}`}>
        {message}
      </p>
    );
  }

  const tone = TONES[variant === 'warning' ? 'warning' : 'error'];
  const compact = variant === 'inline';
  const Icon = compact ? AlertCircle : AlertTriangle;
  return (
    <div
      role="alert"
      className={`flex items-start gap-2 border text-sm ${tone.box} ${
        compact ? 'w-fit max-w-full rounded-md px-3 py-2' : 'rounded-lg p-3'
      } ${className}`}
    >
      <Icon className={`${compact ? 'mt-0.5 h-4 w-4' : 'h-5 w-5'} shrink-0 ${tone.icon}`} aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <p>{message}</p>
        {(details || children) && (
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            {children}
            {details && (
              <button
                type="button"
                className={noticeActionClass}
                aria-expanded={open}
                aria-controls={detailsId}
                onClick={() => setOpen((was) => !was)}
              >
                {open ? 'Hide details' : 'Details'}
              </button>
            )}
          </div>
        )}
        {details && (
          <pre
            id={detailsId}
            hidden={!open}
            className={`mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded p-2 font-mono text-xs text-gray-800 dark:text-gray-200 ${tone.pre}`}
          >
            {details}
          </pre>
        )}
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss"
          title="Dismiss"
          className="-m-1 shrink-0 rounded p-1 opacity-60 hover:bg-black/5 hover:opacity-100 dark:hover:bg-white/10"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      )}
    </div>
  );
};

export default ErrorNotice;
