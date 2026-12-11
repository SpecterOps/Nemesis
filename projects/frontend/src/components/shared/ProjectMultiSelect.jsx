import { Check, ChevronDown } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

import { useUser } from '@/contexts/UserContext';
import { projectLabel } from '@/utils/projectLifecycle';

/**
 * Pick any number of projects by name from a dropdown of checkboxes: the signed-in user's, or `options` (null while
 * they load). The value is the projects' ids. None picked shows `emptyLabel`.
 * @param {{ id?: string, value: string[], onChange: (projectIds: string[]) => void, emptyLabel?: string, className?: string, options?: { id: string, name: string, phase?: string }[] | null }} props
 *   options: a project without its phase (another account's, from GET /users/{id}/projects) shows its name alone
 */
const ProjectMultiSelect = ({ id, value, onChange, emptyLabel = 'All projects', className = '', options }) => {
  const user = useUser();
  const projects = options === undefined ? user.projects : options ?? [];
  const projectsLoaded = options === undefined ? user.projectsLoaded : options !== null;
  const [open, setOpen] = useState(false);
  const root = useRef(/** @type {HTMLDivElement | null} */ (null));

  useEffect(() => {
    if (!open) return undefined;
    /** @param {MouseEvent} e */
    const onPointer = (e) => {
      if (!root.current?.contains(/** @type {Node | null} */ (e.target))) setOpen(false);
    };
    /** @param {KeyboardEvent} e */
    const onKey = (e) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onPointer);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onPointer);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  /** @param {string} projectId */
  const toggle = (projectId) => onChange(value.includes(projectId) ? value.filter((v) => v !== projectId) : [...value, projectId]);
  const nameOf = (/** @type {string} */ projectId) => projects.find((p) => p.id === projectId)?.name ?? projectId;
  const summary = value.length === 0 ? emptyLabel : value.map(nameOf).join(', ');

  return (
    <div ref={root} className="relative">
      <button
        id={id}
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className={`${className} flex items-center justify-between gap-2 text-left`}
      >
        <span className={`truncate ${value.length === 0 ? 'text-gray-500 dark:text-gray-400' : ''}`}>{summary}</span>
        <ChevronDown className="w-4 h-4 shrink-0 text-gray-500" />
      </button>
      {open && (
        <ul
          role="listbox"
          aria-multiselectable="true"
          className="absolute z-20 mt-1 w-full min-w-48 max-h-60 overflow-y-auto rounded-md border border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800 py-1 shadow-lg"
        >
          {!projectsLoaded && <li className="px-3 py-2 text-sm text-gray-500">Loading projects...</li>}
          {projectsLoaded && projects.length === 0 && <li className="px-3 py-2 text-sm text-gray-500">No projects</li>}
          {projects.map((p) => {
            const selected = value.includes(p.id);
            return (
              <li key={p.id} role="option" aria-selected={selected}>
                <button
                  type="button"
                  onClick={() => toggle(p.id)}
                  className="w-full flex items-center gap-2 px-3 py-1.5 text-sm text-left text-gray-900 dark:text-gray-100 hover:bg-gray-100 dark:hover:bg-gray-700"
                >
                  <span
                    className={`flex items-center justify-center w-4 h-4 rounded border ${selected ? 'bg-blue-600 border-blue-600 text-white' : 'border-gray-400 dark:border-gray-500'}`}
                  >
                    {selected && <Check className="w-3 h-3" />}
                  </span>
                  <span className="truncate">{p.phase ? projectLabel({ name: p.name, phase: p.phase }) : p.name}</span>
                </button>
              </li>
            );
          })}
          {value.length > 0 && (
            <li className="border-t border-gray-200 dark:border-gray-700 mt-1 pt-1">
              <button
                type="button"
                onClick={() => onChange([])}
                className="w-full px-3 py-1.5 text-sm text-left text-blue-600 dark:text-blue-400 hover:bg-gray-100 dark:hover:bg-gray-700"
              >
                Clear
              </button>
            </li>
          )}
        </ul>
      )}
    </div>
  );
};

export default ProjectMultiSelect;
