import { AlertTriangle, X } from 'lucide-react';

/**
 * A failure shown in place: what went wrong in plain words, and the underlying error (a service's answer, an
 * exception) behind a Details toggle for whoever needs to report or debug it. Build the props with reportFailure
 * (utils/failure.js), which also logs the error.
 * - inline (default): a line of text next to the control that failed
 * - banner: a boxed notice for a page or section that couldn't load or act
 * - warning: a banner in yellow, for a part of a page that couldn't load while the rest still shows
 * With onDismiss, a × hides it: for a failure that can outlive its cause (a download, a job recorded on the file).
 * @param {{ message: string, details?: string | null, variant?: 'inline' | 'banner' | 'warning', className?: string,
 *   onDismiss?: () => void, children?: import('react').ReactNode }} props
 *   children: actions shown after the message (e.g. a Retry button)
 */
const ErrorNotice = ({ message, details, variant = 'inline', className = '', onDismiss, children }) => {
  const warning = variant === 'warning';
  const dismiss = onDismiss && (
    <button
      type="button"
      onClick={onDismiss}
      aria-label="Dismiss"
      title="Dismiss"
      className="shrink-0 -m-1 p-1 rounded opacity-70 hover:opacity-100 hover:bg-black/5 dark:hover:bg-white/10"
    >
      <X className="w-4 h-4" aria-hidden="true" />
    </button>
  );
  const body = (
    <>
      <p>{message}</p>
      {details && (
        <details className="mt-1">
          <summary className="w-fit cursor-pointer select-none text-xs underline-offset-2 hover:underline">Details</summary>
          <pre className={`mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded ${warning ? 'bg-yellow-100 dark:bg-yellow-950/40' : 'bg-red-50 dark:bg-red-950/40'} p-2 font-mono text-xs text-gray-800 dark:text-gray-200`}>
            {details}
          </pre>
        </details>
      )}
      {children && <div className="mt-2 flex flex-wrap gap-2">{children}</div>}
    </>
  );
  if (variant === 'banner' || warning) {
    const colors = warning
      ? { box: 'bg-yellow-50 dark:bg-yellow-900/20 border-yellow-200 dark:border-yellow-800', icon: 'text-yellow-500 dark:text-yellow-400', text: 'text-yellow-700 dark:text-yellow-300' }
      : { box: 'bg-red-50 dark:bg-red-900/20 border-red-200 dark:border-red-800', icon: 'text-red-600 dark:text-red-400', text: 'text-red-800 dark:text-red-300' };
    return (
      <div role="alert" className={`p-3 border rounded-lg flex items-start gap-2 ${colors.box} ${className}`}>
        <AlertTriangle className={`w-5 h-5 shrink-0 ${colors.icon}`} aria-hidden="true" />
        <div className={`min-w-0 flex-1 text-sm ${colors.text}`}>{body}</div>
        {dismiss && <span className={colors.text}>{dismiss}</span>}
      </div>
    );
  }
  return (
    <div role="alert" className={`text-sm text-red-600 dark:text-red-400 ${dismiss ? 'flex items-start gap-2' : ''} ${className}`}>
      {dismiss ? <div className="min-w-0 flex-1">{body}</div> : body}
      {dismiss}
    </div>
  );
};

export default ErrorNotice;
