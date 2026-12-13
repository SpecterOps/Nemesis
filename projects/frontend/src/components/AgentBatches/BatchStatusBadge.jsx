import { statusLabel } from './batchModel.js';

const TONES = {
  running: 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200',
  stopped: 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200',
  completed: 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200',
  cancelled: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/40 dark:text-yellow-200',
};

/** A batch's status as a coloured label. @param {{ status: string }} props */
const BatchStatusBadge = ({ status }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium ${TONES[/** @type {keyof typeof TONES} */ (status)] ?? TONES.running}`}
  >
    {statusLabel(status)}
  </span>
);

export default BatchStatusBadge;
