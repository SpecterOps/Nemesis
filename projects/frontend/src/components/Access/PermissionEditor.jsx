import { Check } from 'lucide-react';
import { useState } from 'react';
import { createPortal } from 'react-dom';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';

import { actionOf, setPermission, toolMatrix } from './access';
import { Button, useRows } from './shared';

/** @typedef {import('./access').PermissionInfo} PermissionInfo */
/** @typedef {import('./access').Role} Role */
/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */

/** @typedef {{ text: string, rect: DOMRect } | null} Tip */

/**
 * What the permission under the pointer or keyboard focus allows, beside it. Drawn over the page (fixed) so the
 * dialog's scrolling area doesn't cut it off.
 * @param {{ tip: Tip }} props
 */
const PermissionTip = ({ tip }) => {
  if (!tip) return null;
  const width = 288;
  const left = Math.max(8, Math.min(tip.rect.left, window.innerWidth - width - 8));
  // Below the permission, or above it near the bottom of the window
  const below = tip.rect.bottom + 80 < window.innerHeight;
  const style = below ? { left, top: tip.rect.bottom + 6, width } : { left, bottom: window.innerHeight - tip.rect.top + 6, width };
  return createPortal(
    <div
      role="tooltip"
      style={style}
      className="fixed z-[110] pointer-events-none rounded-md bg-gray-900 dark:bg-gray-700 px-3 py-2 text-xs text-white shadow-lg"
    >
      {tip.text}
    </div>,
    document.body,
  );
};

/**
 * One permission's checkbox. Hovering over it, or focusing it, shows what it allows (ONTIP); assistive technology
 * reads that as the checkbox's description. DISABLED (a role that can't be changed here): a mark instead of a greyed
 * native checkbox, whose tick browsers fade, so the role's permissions read at a glance: a solid check and the label
 * at full contrast when held, a faint empty box and a muted label when not. It is still a checkbox to assistive
 * technology (aria-checked, aria-disabled), and focusable for its description.
 * @param {{ permission: PermissionInfo, label: string, selected: string[], onChange: (selected: string[]) => void,
 *   disabled: boolean, idPrefix: string, onTip: (tip: Tip) => void }} props
 */
const Box = ({ permission, label, selected, onChange, disabled, idPrefix, onTip }) => {
  const { name, read, description } = permission;
  const id = `${idPrefix}-${name}`;
  const held = selected.includes(name);
  /** @param {import('react').SyntheticEvent<HTMLElement>} e */
  const show = (e) => description && onTip({ text: description, rect: e.currentTarget.getBoundingClientRect() });
  const describedBy = description ? `${id}-what` : undefined;
  return (
    <label
      htmlFor={disabled ? undefined : id}
      className={`flex items-center gap-2 text-sm cursor-help ${
        !disabled || held ? 'text-gray-900 dark:text-gray-100' : 'text-gray-400 dark:text-gray-500'}`}
      onMouseEnter={show} onMouseLeave={() => onTip(null)} onFocus={show} onBlur={() => onTip(null)}
    >
      {disabled ? (
        <span
          id={id} role="checkbox" aria-checked={held} aria-disabled="true" aria-label={name} aria-describedby={describedBy}
          tabIndex={0}
          className={`inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-sm ${
            held ? 'bg-blue-600 text-white dark:bg-blue-500' : 'border border-gray-300 dark:border-gray-600'}`}
        >
          {held && <Check className="h-3 w-3" strokeWidth={3} aria-hidden="true" />}
        </span>
      ) : (
        <input
          id={id}
          type="checkbox"
          className="h-4 w-4 shrink-0 accent-blue-600 dark:accent-blue-500"
          aria-label={name}
          aria-describedby={describedBy}
          checked={held}
          onChange={(e) => onChange(setPermission(selected, name, e.target.checked))}
        />
      )}
      <span>{label}</span>
      {read && <span className="text-xs text-gray-500 dark:text-gray-400">read</span>}
      {description && <span id={`${id}-what`} className="sr-only">{description}</span>}
    </label>
  );
};

/**
 * The permissions a role of KIND can hold, ticked when it holds them: a system role's system permissions; a project
 * role's project permissions, then each workspace's tools with their actions (read actions marked). Each says what
 * it allows when pointed at or focused. OFFERED, while editing a system role: the permissions the user may give it
 * (those they hold); the others aren't listed, unless the role already holds them.
 * @param {{ kind: 'system' | 'project', catalog: PermissionInfo[], workspaces: WorkspaceInfo[], selected: string[],
 *   onChange: (selected: string[]) => void, disabled: boolean, idPrefix: string,
 *   offered?: (name: string) => boolean }} props
 */
const PermissionEditor = ({ kind, catalog, workspaces, selected, onChange, disabled, idPrefix, offered }) => {
  const [tip, setTip] = useState(/** @type {Tip} */ (null));
  const common = { selected, onChange, disabled, idPrefix, onTip: setTip };
  if (kind === 'system') {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-4 gap-y-1">
        {catalog
          .filter((p) => p.group === 'system' && (disabled || !offered || offered(p.name) || selected.includes(p.name)))
          .map((p) => <Box key={p.name} permission={p} label={p.name} {...common} />)}
        <PermissionTip tip={tip} />
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400 mb-1">Project</p>
        <div className="flex flex-wrap gap-x-6 gap-y-1">
          {catalog.filter((p) => p.group === 'project').map((p) => <Box key={p.name} permission={p} label={actionOf(p.name)} {...common} />)}
        </div>
      </div>
      {toolMatrix(catalog, workspaces).map((w) => (
        <div key={w.name}>
          <p className="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400 mb-1">{w.title}</p>
          <table className="text-sm">
            <tbody>
              {w.tools.map((t) => (
                <tr key={t.name}>
                  <th scope="row" className="pr-4 py-1 text-left font-medium text-gray-700 dark:text-gray-300 align-top whitespace-nowrap">{t.title}</th>
                  <td className="py-1">
                    <div className="flex flex-wrap gap-x-5 gap-y-1">
                      {t.permissions.map((p) => <Box key={p.name} permission={p} label={actionOf(p.name)} {...common} />)}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
      <PermissionTip tip={tip} />
    </div>
  );
};

/**
 * ROLE's permissions, read only, over the dialog that offers it (a grant's): what granting it gives.
 * @param {{ role: Role, onClose: () => void }} props
 */
export const RolePermissionsDialog = ({ role, onClose }) => {
  const catalog = useRows('/api/permissions', "Couldn't load the permissions");
  const workspaces = useRows('/api/workspaces', "Couldn't load the tools");
  const failure = catalog.error ?? workspaces.error;
  return (
    <Dialog open onOpenChange={onClose} size="lg">
      <div className="space-y-4 max-h-[80vh] overflow-y-auto p-1">
        <div>
          <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Permissions of {role.name}</h2>
          {role.description && <p className="text-sm text-gray-500 dark:text-gray-400">{role.description}</p>}
        </div>
        {failure && <ErrorNotice message={failure.message} details={failure.details} />}
        {catalog.loading || workspaces.loading ? (
          <p className="text-sm text-gray-500 dark:text-gray-400">Loading permissions…</p>
        ) : !failure && (
          <PermissionEditor
            kind={role.kind} catalog={catalog.rows} workspaces={workspaces.rows} selected={role.permissions}
            onChange={() => {}} disabled idPrefix={`role-view-${role.id}`}
          />
        )}
        <div className="flex justify-end pt-3 border-t border-gray-200 dark:border-gray-700">
          <Button onClick={onClose}>Close</Button>
        </div>
      </div>
    </Dialog>
  );
};

export default PermissionEditor;
