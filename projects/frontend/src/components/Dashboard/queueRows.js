// Rows for the dashboard's queue list, from GET /api/queues (queue_details keyed by topic)

/** Friendly names, in display order; topics not listed here follow, by name. @type {Array<[string, string]>} */
export const QUEUE_LABELS = [
  ['new_file', 'Files Queued for Processing'],
  ['document_conversion_input', 'Document Conversion'],
  ['titus_input', 'Titus'],
  ['titus_output', 'Titus Results'],
  ['dotnet_input', 'Dotnet Analysis'],
  ['dotnet_output', 'Dotnet Results'],
  ['bulk_enrichment_task', 'Bulk Enrichment Tasks'],
  ['workflow_completed', 'Completed Workflows'],
  ['new_alert', 'Alerts'],
];

/**
 * @typedef {{topic: string, label: string, status: 'ok' | 'missing' | 'unavailable', ready: number, inFlight: number,
 *   consumers: number, error: string | null}} QueueRow
 */

/** @param {unknown} v @returns {number} */
const count = (v) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0);

/**
 * Every topic the API reported. A queue that doesn't exist yet or couldn't be read is marked as such instead of
 * showing a misleading 0 (the API zeroes its counts).
 * @param {Record<string, any> | null | undefined} details
 * @returns {QueueRow[]}
 */
export const buildQueueRows = (details) => {
  if (!details || typeof details !== 'object') return [];
  const order = new Map(QUEUE_LABELS.map(([topic], i) => [topic, i]));
  const labels = new Map(QUEUE_LABELS);
  return Object.entries(details)
    .filter(([, m]) => m && typeof m === 'object')
    .sort(([a], [b]) => (order.get(a) ?? Infinity) - (order.get(b) ?? Infinity) || a.localeCompare(b))
    .map(([topic, m]) => ({
      topic,
      label: labels.get(topic) ?? topic,
      status: m.queue_exists ? 'ok' : m.state === 'missing' ? 'missing' : 'unavailable',
      ready: count(m.ready_messages),
      inFlight: count(m.processing_messages),
      consumers: count(m.consumers),
      error: typeof m.error === 'string' && m.error ? m.error : null,
    }));
};
