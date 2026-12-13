import { progressOf } from './batchModel.js';

/** Each run status's colour in the bar. @type {Record<string, string>} */
const COLORS = {
  succeeded: 'bg-green-500',
  running: 'bg-blue-500',
  queued: 'bg-gray-300 dark:bg-gray-600',
  failed: 'bg-red-500',
  budget_exceeded: 'bg-red-300',
  cancelled: 'bg-yellow-400',
  skipped: 'bg-yellow-200',
};

/**
 * A batch's runs counted by status as a bar and a line of counts.
 * @param {{ runs: Partial<import('./batchModel.js').RunCounts> | undefined, compact?: boolean }} props
 */
const BatchProgress = ({ runs, compact = false }) => {
  const { total, finished, segments } = progressOf(runs);
  const text = `${finished.toLocaleString()} of ${total.toLocaleString()} runs ended`;
  return (
    <div>
      <div
        role="progressbar"
        aria-label="Batch progress"
        aria-valuemin={0}
        aria-valuemax={total}
        aria-valuenow={finished}
        aria-valuetext={text}
        className="flex h-2 w-full overflow-hidden rounded bg-gray-100 dark:bg-gray-800"
      >
        {segments.filter((s) => s.count > 0).map((s) => (
          <div key={s.status} className={COLORS[s.status]} style={{ width: `${s.percent}%` }} title={`${s.count} ${s.status.replace(/_/g, ' ')}`} />
        ))}
      </div>
      <p className="mt-1 text-xs text-gray-600 dark:text-gray-400">
        {compact
          ? text
          : [text, ...segments.filter((s) => s.count > 0).map((s) => `${s.count.toLocaleString()} ${s.status.replace(/_/g, ' ')}`)].join(' · ')}
      </p>
    </div>
  );
};

export default BatchProgress;
