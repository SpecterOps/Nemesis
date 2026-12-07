/**
 * A failure shown in place: what went wrong in plain words, and the underlying error (a service's answer, an
 * exception) behind a Details toggle for whoever needs to report or debug it.
 * @param {{ message: string, details?: string | null, className?: string }} props
 */
const ErrorNotice = ({ message, details, className = '' }) => (
  <div role="alert" className={`text-sm text-red-600 dark:text-red-400 ${className}`}>
    <p>{message}</p>
    {details && (
      <details className="mt-1">
        <summary className="w-fit cursor-pointer select-none text-xs underline-offset-2 hover:underline">Details</summary>
        <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-red-50 dark:bg-red-950/40 p-2 font-mono text-xs text-gray-800 dark:text-gray-200">
          {details}
        </pre>
      </details>
    )}
  </div>
);

export default ErrorNotice;
