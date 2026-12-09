/**
 * What the storage warning shows: nothing (`hidden`, also when the status couldn't be read), or the disks running low
 * on space (`low`; `available` is null when the byte count can't be shown).
 * @typedef {{ kind: 'hidden' }
 *   | { kind: 'low', thresholdPercent: number, disks: { path: string, freePercent: number, available: string | null }[] }} StorageWarningModel
 */

/** @type {StorageWarningModel} */
const HIDDEN_MODEL = { kind: 'hidden' };

/** @param {number} bytes @returns {string | null} null for a negative or non-finite count */
export const formatAvailableBytes = (bytes) => {
  if (!Number.isFinite(bytes) || bytes < 0) return null;
  if (bytes === 0) return '0 B';

  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const unitIndex = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const formatted = bytes / (1024 ** unitIndex);
  const digits = unitIndex === 0 || formatted >= 100 ? 0 : 1;
  return `${formatted.toFixed(digits)} ${units[unitIndex]}`;
};

/** @param {any} data the JSON of GET /api/system/storage-status, unchecked @returns {StorageWarningModel} */
export const getStorageWarningModel = (data) => {
  if (!data || typeof data !== 'object') return HIDDEN_MODEL;
  if (data.enabled === false || data.status === 'disabled') return HIDDEN_MODEL;
  if (data.enabled !== true) return HIDDEN_MODEL;
  if (data.status === 'ok' || data.status === 'unavailable') return HIDDEN_MODEL;
  if (data.status !== 'low' || !Number.isFinite(data.threshold_percent)) return HIDDEN_MODEL;

  if (!Array.isArray(data.disks) || data.disks.length === 0) return HIDDEN_MODEL;
  /** @type {any[]} unchecked JSON, validated field by field below */
  const rawDisks = data.disks;
  const validDisks = rawDisks.filter((disk) => (
    disk &&
    typeof disk.path === 'string' &&
    disk.path.length > 0 &&
    Number.isFinite(disk.free_percent) &&
    Number.isFinite(disk.available_bytes) &&
    disk.available_bytes >= 0
  ));
  const lowDisks = validDisks.filter((disk) => disk.low === true);
  const disks = lowDisks.length > 0 ? lowDisks : validDisks;
  if (disks.length === 0) return HIDDEN_MODEL;

  return {
    kind: 'low',
    thresholdPercent: data.threshold_percent,
    disks: disks.map((disk) => ({
      path: disk.path,
      freePercent: disk.free_percent,
      available: formatAvailableBytes(disk.available_bytes)
    }))
  };
};
