import { FolderOpen } from 'lucide-react';
import { useEffect, useState } from 'react';

import { useUser } from '@/contexts/UserContext';
import { apiFetch } from '@/utils/api';

/**
 * Shown in place of a file the active project doesn't have. A link (an alert, a shared URL) may name a file in
 * another of the user's projects: then this offers to switch to it, and the page reloads there. Otherwise it shows
 * FALLBACK.
 * @param {{ objectId: string, children: import('react').ReactNode }} props
 */
const FileInOtherProject = ({ objectId, children }) => {
  const { project, setProject } = useUser();
  const [other, setOther] = useState(/** @type {string | null | undefined} */ (undefined));

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const response = await apiFetch(`/api/files/${encodeURIComponent(objectId)}/project`);
        const found = response.ok ? (await response.json()).project : null;
        if (!cancelled) setOther(found && found !== project ? found : null);
      } catch {
        if (!cancelled) setOther(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [objectId, project]);

  if (other === undefined) return null;
  if (other === null) return children;
  return (
    <div className="p-4 bg-blue-50 dark:bg-blue-900/20 rounded-lg flex flex-wrap items-center gap-3">
      <FolderOpen className="w-5 h-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
      <p className="text-sm text-gray-800 dark:text-gray-200">
        This file is in the project <span className="font-semibold">{other}</span>, not in the active project{' '}
        <span className="font-semibold">{project}</span>.
      </p>
      <button
        type="button"
        onClick={() => setProject(other)}
        className="px-3 py-1.5 text-sm rounded-md bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 text-white"
      >
        Switch to {other}
      </button>
    </div>
  );
};

export default FileInOtherProject;
