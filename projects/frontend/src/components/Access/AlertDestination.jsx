import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';
import { datesEditable } from '@/utils/projectLifecycle';

import { projectPath } from './access';
import { Button, inputClass, labelClass, useAction, useRows } from './shared';

/**
 * @typedef {{ name: string, label: string, secret: boolean, required: boolean }} AlertField
 * @typedef {{ mode: string, label: string, fields: AlertField[] }} AlertMode
 * @typedef {{ provider: string, label: string, servers: string[], modes: AlertMode[] }} AlertProvider
 * @typedef {{ provider: string, mode: string, server: string | null, fields: Record<string, string> }} Destination
 */

/** The providers a project's finding alerts may go to (GET /api/projects/alert-destination-options) */
export const ALERT_OPTIONS = '/api/projects/alert-destination-options';

/**
 * The fields of an alert destination, inside a form that reads them with readDestination. The provider and method
 * are chosen here; the values typed (credentials among them) stay in the form's inputs, never in state.
 * @param {{ options: AlertProvider[], none?: string }} props NONE: the choice that sets no destination of the project's own
 */
export const DestinationFields = ({ options, none = "The deployment's alert channels" }) => {
  const [provider, setProvider] = useState('');
  const [mode, setMode] = useState('');
  const selected = options.find((option) => option.provider === provider);
  const selectedMode = selected?.modes.find((option) => option.mode === mode);
  return (
    <fieldset className="space-y-2">
      <label className={labelClass}>
        Send finding alerts to
        <select className={inputClass} name="alert_provider" value={provider} onChange={(event) => {
          const value = event.target.value;
          setProvider(value);
          setMode(options.find((option) => option.provider === value)?.modes[0]?.mode ?? '');
        }}>
          <option value="">{none}</option>
          {options.map((option) => <option key={option.provider} value={option.provider}>{option.label}</option>)}
        </select>
      </label>
      {selected && (
        <div key={provider} className="space-y-2">
          {selected.modes.length > 1 && (
            <label className={labelClass}>
              Configuration method
              <select className={inputClass} name="alert_mode" value={mode} onChange={(event) => setMode(event.target.value)}>
                {selected.modes.map((method) => <option key={method.mode} value={method.mode}>{method.label}</option>)}
              </select>
            </label>
          )}
          {selected.modes.length === 1 && <input type="hidden" name="alert_mode" value={mode} />}
          {selected.servers.length > 0 && (
            <label className={labelClass}>
              Server
              <select className={inputClass} name="alert_server" required defaultValue="">
                <option value="" disabled>Select a server</option>
                {selected.servers.map((server) => <option key={server} value={server}>{server}</option>)}
              </select>
            </label>
          )}
          <div key={mode} className="space-y-2">
            {selectedMode?.fields.map((field) => (
              <label key={field.name} className={labelClass}>
                {field.label}
                <input
                  className={inputClass} name={`alert_field_${field.name}`}
                  type={field.secret ? 'password' : 'text'} required={field.required} maxLength={512}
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
  if (typeof provider !== 'string' || !provider) return null;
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

/**
 * Where a project's finding alerts go: the deployment's channels, or a destination of its own, set here with
 * project:ManageTools (MANAGE). A destination is write-only: once saved only the fact that one is set is shown.
 * @param {{ project: import('@/utils/projectLifecycle').Project, manage: boolean, onChanged: () => Promise<void> }} props
 */
const AlertDestination = ({ project, manage, onChanged }) => {
  // Once the data is being deleted no alert goes out, and the destination is gone
  const open = manage && datesEditable(project);
  const options = useRows(open ? ALERT_OPTIONS : null, "Couldn't load the alert providers");
  const action = useAction();
  const [problem, setProblem] = useState('');
  // Remounts the fields after a save, so nothing typed stays in the page
  const [version, setVersion] = useState(0);
  const path = `${projectPath(project.id)}/alert-destination`;

  /** @param {import('react').FormEvent<HTMLFormElement>} event */
  const save = async (event) => {
    event.preventDefault();
    const destination = readDestination(event.currentTarget);
    if (!destination) {
      setProblem('Choose where the alerts go.');
      return;
    }
    setProblem('');
    const ok = await action.run("Couldn't save the alert destination", async () => {
      await apiJson(path, { method: 'PUT', body: destination });
      await onChanged();
    });
    if (ok) setVersion((v) => v + 1);
  };

  const clear = () =>
    void action.run("Couldn't remove the alert destination", async () => {
      await apiJson(path, { method: 'DELETE' });
      await onChanged();
    });

  const failure = action.error ?? options.error;
  return (
    <section aria-label="Alert destination" className="space-y-2 border-t pt-3 dark:border-gray-700">
      <h4 className="text-sm font-semibold text-gray-900 dark:text-gray-100">Alert destination</h4>
      <p className="text-sm text-gray-600 dark:text-gray-400">
        {project.alert_destination_configured
          ? "Finding alerts go to this project's own destination. It isn't shown again once saved: save a new one to replace it."
          : "Finding alerts go to the deployment's alert channels."}
        {' '}Alerts are only sent while alert notifications are on.
      </p>
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      {open && project.alert_destination_configured && (
        <Button size="sm" disabled={action.busy} onClick={clear}>Use the deployment&apos;s channels</Button>
      )}
      {open && options.rows.length > 0 && (
        <form key={version} onSubmit={(event) => void save(event)} className="space-y-2" aria-label="New alert destination">
          <DestinationFields options={/** @type {AlertProvider[]} */ (options.rows)} none="Choose a provider" />
          {problem && <ErrorNotice variant="field" message={problem} />}
          <Button size="sm" kind="primary" type="submit" disabled={action.busy}>Save alert destination</Button>
        </form>
      )}
    </section>
  );
};

export default AlertDestination;
