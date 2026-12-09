import { useEffect, useState } from 'react';
import { useAuth } from '@/contexts/AuthContext';
import { useUser } from '@/contexts/UserContext';
import { getHasuraWsClient } from '@/utils/hasura';
import { getToken } from '@/utils/session';

// The look of the badge counting them, beside File Upload in the sidebar and Container Upload on the upload page
export const ACTIVE_CONTAINERS_BADGE = 'bg-emerald-100 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300';

/** @param {number} count */
export const activeContainersLabel = (count) => `${count} container upload${count === 1 ? '' : 's'} in progress`;

/**
 * Container uploads in the active project still being extracted or processed, kept live (0 without files:Read).
 * The table has a row per container, so counting it live is cheap.
 * @returns {number}
 */
export function useActiveContainers() {
  const { can } = useAuth();
  const canReadFiles = can('files:Read');
  const { project } = useUser();
  const [count, setCount] = useState(0);

  useEffect(() => {
    if (!canReadFiles) return undefined;
    return getHasuraWsClient().subscribe(
      {
        query: `subscription WatchActiveContainers {
          container_processing_aggregate(where: { status: { _in: ["submitted", "processing", "extracting", "extracted"] } }) {
            aggregate { count }
          }
        }`,
      },
      {
        next: (result) => {
          const data = /** @type {{ container_processing_aggregate?: { aggregate?: { count?: number } } } | null | undefined} */ (result?.data);
          const value = data?.container_processing_aggregate?.aggregate?.count;
          if (typeof value === 'number') setCount(value);
        },
        error: (error) => {
          if (getToken() !== null) console.error('Active containers subscription error:', error);
        },
        complete: () => {},
      }
    );
  }, [canReadFiles, project]);

  return canReadFiles ? count : 0;
}
