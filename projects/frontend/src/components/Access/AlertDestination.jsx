import { Bell, Info, Lock } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';
import { datesEditable } from '@/utils/projectLifecycle';

import AlertFilters, { useAlertFilters } from './AlertFilters';
import { projectPath } from './access';
import { Button, inputClass, labelClass, useAction, useRows } from './shared';

/**
 * @typedef {{ name: string, label: string, secret: boolean, required: boolean, example: string, help: string }} AlertField
 * @typedef {{ mode: string, label: string, help: string, example: string, fields: AlertField[] }} AlertMode
 * @typedef {{ provider: string, label: string, servers: string[], modes: AlertMode[] }} AlertProvider
 * @typedef {{ provider: string, mode: string, server: string | null, fields: Record<string, string> }} Destination
 */

/** The providers a project's finding alerts may go to (GET /api/projects/alert-destination-options) */
export const ALERT_OPTIONS = '/api/projects/alert-destination-options';

/** The switch that sends a project's alerts at all (common.workspaces.ALERTS) */
export const ALERTS_TOOL = 'alerts';

// The choices that are not a provider, so readDestination finds no destination in them: no alerts, and the project's
// own destination as it is saved
const NO_ALERTS = '-no-alerts-';
export const SAVED = '-saved-';

const codeClass = 'px-1 py-0.5 rounded bg-white/70 dark:bg-gray-900/50 font-mono text-[0.85em] break-all';

/**
 * Help text, with each `backticked` literal value set as code.
 * @param {{ text: string }} props
 */
const Rich = ({ text }) => text.split('`').map((part, index) => (
  // eslint-disable-next-line react/no-array-index-key -- the parts of a fixed text never reorder
  index % 2 ? <code key={index} className={codeClass}>{part}</code> : part
));

/**
 * What to enter for a configuration method: what it is, an example of where the values come from, and each field.
 * @param {{ mode: AlertMode }} props
 */
const MethodHelp = ({ mode }) => (
  <div role="note" className="sm:col-span-2 flex gap-2.5 p-3 rounded-lg bg-blue-50 dark:bg-blue-900/20 text-sm text-gray-700 dark:text-gray-300">
    <Info className="w-4 h-4 mt-0.5 shrink-0 text-blue-600 dark:text-blue-400" aria-hidden="true" />
    <div className="min-w-0 space-y-2">
      <p><Rich text={mode.help} /></p>
      {mode.example && (
        <p className="px-2 py-1.5 rounded bg-white/70 dark:bg-gray-900/50 font-mono text-xs break-all">
          <span className="sr-only">Example: </span>{mode.example}
        </p>
      )}
      <dl className="space-y-1">
        {mode.fields.filter((field) => field.help).map((field) => (
          <div key={field.name}>
            <dt className="inline font-medium text-gray-900 dark:text-gray-100">{field.label}: </dt>
            <dd className="inline"><Rich text={field.help} /></dd>
          </div>
        ))}
      </dl>
    </div>
  </div>
);

/**
 * The fields of an alert destination, inside a form that reads them with readDestination. The provider and method
 * are chosen here; the values typed (credentials among them) stay in the form's inputs, never in state. Above a
 * method's fields a note says what to enter in each, with an example.
 * NOALERTS offers "No alerts": ON when it is chosen, ONCHANGE told when it is chosen or another choice replaces it.
 * Or the choice is the caller's: CHOICE and ONCHOICE, with EXTRA choices listed first. WIDE: the choice as wide as
 * the fields (otherwise kept narrow in a wide form). LABEL names the choice.
 * @param {{
 *   options: AlertProvider[], none?: string, noAlerts?: { on: boolean, onChange: (on: boolean) => void },
 *   choice?: string, onChoice?: (choice: string) => void, extra?: { value: string, label: string }[], wide?: boolean,
 *   label?: string,
 * }} props NONE: the choice that sets no destination of the project's own
 */
export const DestinationFields = ({ options, none = "The deployment's alert destination", noAlerts, choice, onChoice, extra = [], wide = false, label = 'Send finding alerts to' }) => {
  const [own, setOwn] = useState('');
  const [mode, setMode] = useState('');
  const provider = choice ?? own;
  const selected = options.find((option) => option.provider === provider);
  const selectedMode = selected?.modes.find((option) => option.mode === mode);
  return (
    <fieldset className="space-y-2">
      <label className={labelClass}>
        {/* The card's heading says it beside a wide form: the label is then for screen readers only */}
        <span className={wide ? 'sr-only' : undefined}>{label}</span>
        <select className={`${inputClass} block ${wide ? '' : 'max-w-sm'}`} name="alert_provider" value={noAlerts?.on ? NO_ALERTS : provider} onChange={(event) => {
          const value = event.target.value;
          const off = value === NO_ALERTS;
          setMode(options.find((option) => option.provider === value)?.modes[0]?.mode ?? '');
          if (onChoice) return onChoice(value);
          setOwn(off ? '' : value);
          if (noAlerts && off !== noAlerts.on) noAlerts.onChange(off);
          return undefined;
        }}>
          {noAlerts && <option value={NO_ALERTS}>No alerts</option>}
          {extra.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          <option value="">{none}</option>
          {options.map((option) => <option key={option.provider} value={option.provider}>{option.label}</option>)}
        </select>
      </label>
      {selected && !noAlerts?.on && (
        <div key={provider} className="grid gap-3 sm:grid-cols-2">
          {selected.modes.length > 1 && (
            <label className={`${labelClass} sm:col-span-2`}>
              Configuration method
              <select className={inputClass} name="alert_mode" value={mode} onChange={(event) => setMode(event.target.value)}>
                {selected.modes.map((method) => <option key={method.mode} value={method.mode}>{method.label}</option>)}
              </select>
            </label>
          )}
          {selected.modes.length === 1 && <input type="hidden" name="alert_mode" value={mode} />}
          {selected.servers.length > 0 && (
            <label className={`${labelClass} sm:col-span-2`}>
              Server
              <select className={inputClass} name="alert_server" required defaultValue="">
                <option value="" disabled>Select a server</option>
                {selected.servers.map((server) => <option key={server} value={server}>{server}</option>)}
              </select>
            </label>
          )}
          <div key={mode} className="contents">
            {selectedMode?.help && <MethodHelp mode={selectedMode} />}
            {selectedMode?.fields.map((field) => (
              <label key={field.name} className={labelClass}>
                {field.label}{field.required ? '' : ' (optional)'}
                <input
                  className={inputClass} name={`alert_field_${field.name}`}
                  type={field.secret ? 'password' : 'text'} required={field.required} maxLength={512}
                  placeholder={field.example}
                  autoComplete={field.secret ? 'new-password' : 'off'} spellCheck={false}
                />
              </label>
            ))}
          </div>
        </div>
      )}
    </fieldset>
  );
};

/**
 * The destination filled in on FORM, or null when none was chosen.
 * @param {HTMLFormElement} form
 * @returns {Destination | null}
 */
export const readDestination = (form) => {
  const data = new FormData(form);
  const provider = data.get('alert_provider');
  if (typeof provider !== 'string' || !provider || provider === NO_ALERTS || provider === SAVED) return null;
  /** @type {Record<string, string>} */
  const fields = {};
  for (const [key, value] of data.entries()) {
    if (key.startsWith('alert_field_') && typeof value === 'string' && value !== '') fields[key.slice('alert_field_'.length)] = value;
  }
  const server = data.get('alert_server');
  const mode = data.get('alert_mode');
  return {
    provider, mode: typeof mode === 'string' ? mode : '', server: typeof server === 'string' && server ? server : null, fields,
  };
};

/** @type {Record<string, string>} */
const CHOICE_LABELS = {
  [NO_ALERTS]: 'No alerts',
  [SAVED]: "This project's own destination",
  '': "The deployment's alert destination",
};

/**
 * Where a project's finding alerts go: nowhere, the deployment's destination, or one of its own, chosen here
 * with project:ManageTools (MANAGE). The choice starts at what is saved and Save applies a new one. A destination is
 * write-only: once saved only the fact that one is set is shown. ALERTSON is the project's Alert notifications switch,
 * SETALERTSON switches it (both absent: no "No alerts" choice). While alerts are on, which findings are alerted on
 * (AlertFilters) is under it, saved with the same Save.
 * A card in two columns: what the section is for on the left, its configuration on the right, Save in a footer.
 * @param {{
 *   project: import('@/utils/projectLifecycle').Project, manage: boolean, onChanged: () => Promise<void>,
 *   alertsOn?: boolean, setAlertsOn?: (on: boolean) => Promise<boolean>,
 * }} props
 */
const AlertDestination = ({ project, manage, onChanged, alertsOn = true, setAlertsOn }) => {
  // Once the data is being deleted no alert goes out, and the destination is gone
  const open = manage && datesEditable(project);
  const options = useRows(open ? ALERT_OPTIONS : null, "Couldn't load the alert providers");
  const saved = !alertsOn && setAlertsOn ? NO_ALERTS : project.alert_destination_configured ? SAVED : '';
  const filters = useAlertFilters(project.id, alertsOn || open);
  const purpose = (
    <div className="space-y-1">
      <div className="flex items-center gap-2">
        <Bell className="w-5 h-5 shrink-0 text-gray-500 dark:text-gray-400" aria-hidden="true" />
        <h3 id="project-alerts-title" className="text-lg font-semibold text-gray-900 dark:text-gray-100">Alerts</h3>
      </div>
      <p className="text-sm text-gray-500 dark:text-gray-400">Where the project&apos;s finding alerts are sent, and which findings are.</p>
    </div>
  );
  return (
    <section
      id="project-alerts" aria-labelledby="project-alerts-title"
      className="bg-white dark:bg-dark-secondary rounded-lg shadow-sm border border-gray-200 dark:border-gray-700 scroll-mt-4"
    >
      {open && options.rows.length > 0 ? (
        // Starts afresh at what is saved whenever that changes, so nothing typed stays in the page
        <AlertForm
          key={saved} saved={saved} project={project} options={/** @type {AlertProvider[]} */ (options.rows)}
          onChanged={onChanged} alertsOn={alertsOn} setAlertsOn={setAlertsOn} purpose={purpose} filters={filters}
        />
      ) : (
        <>
        <div className={COLUMNS}>
          {purpose}
          <div className="space-y-3">
            {options.error && <ErrorNotice message={options.error.message} details={options.error.details} />}
            <dl className="grid grid-cols-[auto_1fr] gap-x-6 text-sm">
              <dt className="text-gray-500 dark:text-gray-400">Sent to</dt>
              <dd className="text-gray-900 dark:text-gray-100">{CHOICE_LABELS[saved]}</dd>
            </dl>
          </div>
        </div>
        {alertsOn && <AlertFilters filters={filters} editable={false} />}
        </>
      )}
    </section>
  );
};

// The card's two columns: its purpose (30%) and its configuration (70%), one above the other on narrow screens
const COLUMNS = 'p-6 grid gap-6 lg:grid-cols-[3fr_7fr] items-start';

/**
 * The form of AlertDestination, starting at SAVED (the choice as it is saved), with PURPOSE in its left column, and
 * the project's alert FILTERS under it unless "No alerts" is chosen.
 * @param {{
 *   saved: string, project: import('@/utils/projectLifecycle').Project, options: AlertProvider[],
 *   onChanged: () => Promise<void>, alertsOn: boolean, setAlertsOn?: (on: boolean) => Promise<boolean>,
 *   purpose: import('react').ReactNode, filters: import('./AlertFilters').AlertFilterState,
 * }} props
 */
const AlertForm = ({ saved, project, options, onChanged, alertsOn, setAlertsOn, purpose, filters }) => {
  const [choice, setChoice] = useState(saved);
  const [problem, setProblem] = useState('');
  const action = useAction();
  const path = `${projectPath(project.id)}/alert-destination`;
  const extra = [
    ...(setAlertsOn ? [{ value: NO_ALERTS, label: CHOICE_LABELS[NO_ALERTS] }] : []),
    ...(project.alert_destination_configured ? [{ value: SAVED, label: `${CHOICE_LABELS[SAVED]} (saved)` }] : []),
  ];
  // What is sent leaves the alerts on, unless "No alerts" is chosen
  const switchOn = async () => alertsOn || !setAlertsOn || setAlertsOn(true);

  /** @param {import('react').FormEvent<HTMLFormElement>} event */
  const save = async (event) => {
    event.preventDefault();
    setProblem('');
    // The filters first: a refused one leaves the destination as it was
    if (choice !== NO_ALERTS && filters.changed && !await action.run("Couldn't save the alert filters", filters.save)) return undefined;
    if (choice === saved) return undefined;
    if (choice === NO_ALERTS) {
      await setAlertsOn?.(false);
    } else if (choice === SAVED) {
      await switchOn();
    } else if (choice === '') {
      const removed = !project.alert_destination_configured || await action.run("Couldn't remove the alert destination", async () => {
        await apiJson(path, { method: 'DELETE' });
        await onChanged();
      });
      if (removed) await switchOn();
    } else {
      const destination = readDestination(event.currentTarget);
      if (!destination) return setProblem('Choose where the alerts go.');
      const ok = await action.run("Couldn't save the alert destination", async () => {
        await apiJson(path, { method: 'PUT', body: destination });
        await onChanged();
      });
      if (ok) await switchOn();
    }
    return undefined;
  };

  return (
    <form onSubmit={(event) => void save(event)} aria-label="Alert destination">
      <div className={COLUMNS}>
        {purpose}
        {/* Side by side, the dropdown is level with the first line of the description under the heading */}
        <div className="space-y-3 lg:pt-6">
          <DestinationFields options={options} choice={choice} onChoice={setChoice} extra={extra} wide />
          {/* Under the credentials, once a provider is chosen */}
          {options.some((option) => option.provider === choice) && (
            <p className="flex items-center gap-1.5 text-xs text-gray-500 dark:text-gray-400">
              <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              Once saved, these details can&apos;t be viewed again, only replaced.
            </p>
          )}
          {problem && <ErrorNotice variant="field" message={problem} />}
          {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
        </div>
      </div>
      {choice !== NO_ALERTS && <AlertFilters filters={filters} editable />}
      <div className="flex justify-end border-t border-gray-200 dark:border-gray-700 px-6 py-4">
        <Button size="sm" kind="primary" type="submit" disabled={(choice === saved && !(filters.changed && choice !== NO_ALERTS)) || action.busy}>Save</Button>
      </div>
    </form>
  );
};

export default AlertDestination;
