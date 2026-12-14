import { Lock, Send } from 'lucide-react';
import { useState } from 'react';

import { DestinationFields, readDestination, SAVED } from '@/components/Access/AlertDestination';
import { Badge, Button, Panel, useAction, useRows } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';

/**
 * @typedef {import('@/components/Access/AlertDestination').AlertProvider} AlertProvider
 * @typedef {{ purpose: 'alerts' | 'feedback', provider: string | null, provider_label: string | null }} SavedDestination
 */

/** Where the deployment's alerts go, and the providers they may go to */
const DESTINATIONS = '/api/system/alert-destinations';
const OPTIONS = '/api/system/alert-destination-options';

/** What each destination is for; NONE the choice that sets none, UNSET what is shown while none is */
const PURPOSES = {
  alerts: {
    title: 'Finding alerts',
    description: "Findings of the projects that don't send their alerts to a destination of their own.",
    label: 'Send finding alerts to',
    none: 'Nowhere (no alerts are sent)',
    unset: 'Not sent',
    tone: /** @type {const} */ ('amber'),
  },
  feedback: {
    title: 'File feedback',
    description: 'What users report about a file: a missing parser or viewer, or sensitive data that was missed.',
    label: 'Send file feedback to',
    none: 'The same place as finding alerts',
    unset: 'With finding alerts',
    tone: /** @type {const} */ ('gray'),
  },
};

/**
 * Where the deployment's alerts go (Settings > Alerts): finding alerts and file feedback, each to a provider chosen
 * like a project's destination. Holders of settings:Manage (MANAGE) change them; others see only the providers.
 * @param {{ manage: boolean }} props
 */
const DeploymentAlertDestinations = ({ manage }) => {
  const saved = useRows(DESTINATIONS, "Couldn't load where alerts are sent");
  const options = useRows(manage ? OPTIONS : null, "Couldn't load the alert providers");
  // Bumped by each save, so the forms start afresh and nothing typed stays in the page
  const [version, setVersion] = useState(0);
  const rows = /** @type {SavedDestination[]} */ (saved.rows);
  const editable = manage && options.rows.length > 0;
  const changed = async () => {
    await saved.reload();
    setVersion((v) => v + 1);
  };
  return (
    <Panel
      id="alert-destinations" icon={Send} title="Alert destinations"
      description="Where the deployment's alerts are sent. A project can send its finding alerts to a destination of its own instead, in its Tools tab."
    >
      {saved.error && <ErrorNotice message={saved.error.message} details={saved.error.details} />}
      {options.error && <ErrorNotice message={options.error.message} details={options.error.details} />}
      <div className="divide-y divide-gray-200 dark:divide-gray-700">
        {rows.map((row) => (editable ? (
          <DestinationForm
            key={`${row.purpose}:${version}`} saved={row} options={/** @type {AlertProvider[]} */ (options.rows)}
            onChanged={changed}
          />
        ) : <Destination key={row.purpose} saved={row} />))}
      </div>
    </Panel>
  );
};

/**
 * What a destination is for and the provider it uses, or what happens without one.
 * @param {{ saved: SavedDestination }} props
 */
const Summary = ({ saved }) => {
  const text = PURPOSES[saved.purpose];
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <h4 className="font-medium text-gray-900 dark:text-gray-100">{text.title}</h4>
        <p className="text-sm text-gray-500 dark:text-gray-400">{text.description}</p>
      </div>
      <Badge tone={saved.provider ? 'green' : text.tone}>{saved.provider_label ?? text.unset}</Badge>
    </div>
  );
};

/** @param {{ saved: SavedDestination }} props */
const Destination = ({ saved }) => <div className="py-4 first:pt-0 last:pb-0"><Summary saved={saved} /></div>;

/**
 * A destination's form, starting at what is SAVED; Save replaces it, removes it, or keeps it.
 * @param {{ saved: SavedDestination, options: AlertProvider[], onChanged: () => Promise<void> }} props
 */
const DestinationForm = ({ saved, options, onChanged }) => {
  const start = saved.provider ? SAVED : '';
  const [choice, setChoice] = useState(start);
  const [problem, setProblem] = useState('');
  const action = useAction();
  const text = PURPOSES[saved.purpose];
  const path = `${DESTINATIONS}/${saved.purpose}`;
  const extra = saved.provider ? [{ value: SAVED, label: `${saved.provider_label} (saved)` }] : [];

  /** @param {import('react').FormEvent<HTMLFormElement>} event */
  const save = async (event) => {
    event.preventDefault();
    setProblem('');
    if (choice === '') {
      await action.run("Couldn't remove the destination", async () => {
        await apiJson(path, { method: 'DELETE' });
        await onChanged();
      });
      return;
    }
    const destination = readDestination(event.currentTarget);
    if (!destination) {
      setProblem('Choose where to send them.');
      return;
    }
    await action.run("Couldn't save the destination", async () => {
      await apiJson(path, { method: 'PUT', body: destination });
      await onChanged();
    });
  };

  return (
    <form onSubmit={(event) => void save(event)} aria-label={text.title} className="py-4 first:pt-0 last:pb-0 space-y-3">
      <Summary saved={saved} />
      <DestinationFields options={options} label={text.label} none={text.none} choice={choice} onChoice={setChoice} extra={extra} />
      {options.some((option) => option.provider === choice) && (
        <p className="flex items-start gap-1.5 text-xs text-gray-500 dark:text-gray-400">
          <Lock className="w-3.5 h-3.5 mt-px shrink-0" aria-hidden="true" />
          <span>
            Once saved, these details can&apos;t be viewed again, only replaced. Alerts reach the provider only if the
            deployment&apos;s egress allowlist for alerting includes the host it calls.
          </span>
        </p>
      )}
      {problem && <ErrorNotice variant="field" message={problem} />}
      {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
      <div className="flex justify-end">
        <Button size="sm" kind="primary" type="submit" disabled={choice === start || action.busy}>Save</Button>
      </div>
    </form>
  );
};

export default DeploymentAlertDestinations;
