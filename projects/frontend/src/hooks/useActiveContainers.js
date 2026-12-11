import { useEffect, useState } from 'react';
import { useUser } from '@/contexts/UserContext';
import { subscribeToChanges } from '@/utils/changes';

// The look of the badge counting them, beside File Upload in the sidebar and Container Upload on the upload page
export const ACTIVE_CONTAINERS_BADGE = 'bg-emerald-100 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300';

/** @param {number} count */
export const activeContainersLabel = (count) => `${count} container upload${count === 1 ? '' : 's'} in progress`;

/**
 * Container uploads in the active project still being extracted or processed, kept current (0 without files:List).
 * @returns {number}
 */
export function useActiveContainers() {
  const { projectId, can } = useUser();
  const canReadFiles = can('files:List');
  const [count, setCount] = useState(0);

  useEffect(() => {
    if (!canReadFiles) return undefined;
    return subscribeToChanges((changes) => setCount(changes.active_containers));
  }, [canReadFiles, projectId]);

  return canReadFiles ? count : 0;
}
