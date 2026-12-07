/**
 * What the storage warning shows: nothing (`hidden`), that the status couldn't be read (`unavailable`), or the disks
 * running low on space (`low`; `available` is null when the byte count can't be shown).
 * @typedef {{ kind: 'hidden' }
 *   | { kind: 'unavailable' }
 *   | { kind: 'low', thresholdPercent: number, disks: { path: string, freePercent: number, available: string | null }[] }} StorageWarningModel
 */

/** @type {StorageWarningModel} */
const UNAVAILABLE_MODEL = { kind: 'unavailable' };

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
  if (!data || typeof data !== 'object') return UNAVAILABLE_MODEL;
  if (data.enabled === false || data.status === 'disabled') return { kind: 'hidden' };
  if (data.enabled !== true) return UNAVAILABLE_MODEL;
  if (data.status === 'ok') return { kind: 'hidden' };
  if (data.status === 'unavailable') return UNAVAILABLE_MODEL;
  if (data.status !== 'low' || !Number.isFinite(data.threshold_percent)) return UNAVAILABLE_MODEL;

  if (!Array.isArray(data.disks) || data.disks.length === 0) return UNAVAILABLE_MODEL;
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
  if (disks.length === 0) return UNAVAILABLE_MODEL;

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
