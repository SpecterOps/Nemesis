import { Plug, PlusCircle } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';

import { Button, cellClass, headClass, inputClass, labelClass, Panel, useAction, useConfirm, useRows } from './shared';

const KINDS = [
  { value: 'mcp_oauth', label: 'Users approve access at the server (OAuth)' },
  { value: 'static_bearer', label: 'Users paste a token of theirs' },
];
/** @typedef {import('./Connections').Connector} Connector */

const EMPTY = { name: '', kind: 'mcp_oauth', url: '', description: '', client_id: '', client_secret: '', issuer: '' };

// Connectors: MCP servers the chatbot can use as the user who is asking (each user connects in Settings > Connections)
const ConnectorsTab = () => {
  const connectors = useRows('/api/connectors', "Couldn't load the connectors");
  const [form, setForm] = useState(EMPTY);
  const action = useAction();
  const confirm = useConfirm();
  /** @param {keyof typeof EMPTY} field */
  const set = (field) => (/** @type {import('react').ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>} */ e) => setForm((f) => ({ ...f, [field]: e.target.value }));
  const oauth = form.kind === 'mcp_oauth';

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    /** @type {{ name: string, kind: string, url: string, description: string, client_id?: string, issuer?: string, client_secret?: string }} */
    const body = { name: form.name, kind: form.kind, url: form.url.trim(), description: form.description };
    if (oauth && form.client_id) {
      body.client_id = form.client_id;
      body.issuer = form.issuer.trim();
    }
    if (oauth && form.client_id && form.client_secret) body.client_secret = form.client_secret;
    const ok = await action.run("Couldn't add the connector", () => apiJson('/api/connectors', { method: 'POST', body }));
    if (ok) {
      setForm(EMPTY);
      await connectors.reload();
    }
  };

  /**
   * @param {Connector} connector
   * @param {'PATCH' | 'DELETE'} method
   * @param {object} [body]
   */
  const change = (connector, method, body) =>
    action.run(`Couldn't ${method === 'DELETE' ? 'delete' : 'change'} ${connector.name}`, async () => {
      await apiJson(`/api/connectors/${connector.id}`, { method, body });
      await connectors.reload();
    });

  /** @param {Connector} connector */
  const remove = async (connector) => {
    const sure = await confirm.ask({
      title: `Delete ${connector.name}?`,
      message: "Everyone's connection to it is removed.",
      confirmLabel: 'Delete connector',
    });
    if (!sure) return;
    void change(connector, 'DELETE');
  };

  const failure = action.error ?? connectors.error;

  return (
    <div className="space-y-6">
      {confirm.dialog}
      <Panel
        title="Connectors"
        icon={Plug}
        description={
          <>
            MCP servers the chatbot can use as the person asking. Each person connects their own account on their Account
            page; the server then applies that person&apos;s access. The server&apos;s host (and its authorization server&apos;s)
            must also be on the egress proxy&apos;s connectors allow-list.
          </>
        }
      >
        {failure && <ErrorNotice message={failure.message} details={failure.details} />}
        {connectors.rows.length === 0 && !connectors.loading ? (
          <p className="text-sm text-gray-600 dark:text-gray-400">No connectors yet.</p>
        ) : (
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Name</th>
                <th className={headClass}>Server</th>
                <th className={headClass}>Users connect by</th>
                <th className={headClass}>State</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {connectors.rows.map((c) => (
                <tr key={c.id}>
                  <td className={cellClass}>
                    <div className="font-medium">{c.name}</div>
                    {c.description && <div className="text-gray-500 dark:text-gray-400">{c.description}</div>}
                  </td>
                  <td className={`${cellClass} break-all`}>{c.url}</td>
                  <td className={cellClass}>{c.kind === 'mcp_oauth' ? 'Approving access (OAuth)' : 'Pasting a token'}</td>
                  <td className={cellClass}>{c.enabled ? 'On' : 'Off'}</td>
                  <td className={`${cellClass} text-right whitespace-nowrap space-x-2`}>
                    <Button size="sm" disabled={action.busy} onClick={() => void change(c, 'PATCH', { enabled: !c.enabled })}>
                      {c.enabled ? 'Switch off' : 'Switch on'}
                    </Button>
                    <Button size="sm" kind="subtleDanger" disabled={action.busy} onClick={() => void remove(c)}>Delete</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title="Add a connector" icon={PlusCircle} description="An outside MCP server the chatbot may call for its users.">
        <form onSubmit={(e) => void create(e)} className="grid gap-3 md:grid-cols-2">
          <div>
            <label htmlFor="connector-name" className={labelClass}>Name (lowercase letters, digits, - and _)</label>
            <input id="connector-name" value={form.name} onChange={set('name')} className={inputClass} required maxLength={64} pattern="[a-z0-9][a-z0-9_\-]*" />
          </div>
          <div>
            <label htmlFor="connector-kind" className={labelClass}>How users connect</label>
            <select id="connector-kind" value={form.kind} onChange={set('kind')} className={inputClass}>
              {KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
            </select>
          </div>
          <div className="md:col-span-2">
            <label htmlFor="connector-url" className={labelClass}>MCP server URL</label>
            <input id="connector-url" type="url" value={form.url} onChange={set('url')} className={inputClass} required placeholder="https://mcp.example.com/mcp" />
            <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Fixed once added: users&apos; credentials are issued for this server.</p>
          </div>
          <div className="md:col-span-2">
            <label htmlFor="connector-description" className={labelClass}>Description</label>
            <input id="connector-description" value={form.description} onChange={set('description')} className={inputClass} maxLength={1024} />
          </div>
          {oauth && (
            <>
              <div>
                <label htmlFor="connector-client-id" className={labelClass}>Client ID (optional)</label>
                <input id="connector-client-id" value={form.client_id} onChange={set('client_id')} className={inputClass} autoComplete="off" />
                <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                  Only for servers that don&apos;t register clients themselves. Leave empty otherwise. Register the redirect URI{' '}
                  <code className="break-all">{`${window.location.origin}/api/connectors/oauth/callback/${form.name || '<name>'}`}</code>.
                </p>
              </div>
              <div>
                <label htmlFor="connector-client-secret" className={labelClass}>Client secret (optional)</label>
                <input id="connector-client-secret" type="password" value={form.client_secret} onChange={set('client_secret')} className={inputClass} autoComplete="off" disabled={!form.client_id} />
              </div>
              {form.client_id && (
                <div className="md:col-span-2">
                  <label htmlFor="connector-issuer" className={labelClass}>Authorization server issuer</label>
                  <input id="connector-issuer" type="url" value={form.issuer} onChange={set('issuer')} className={inputClass} required placeholder="https://login.example.com/" />
                  <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Where the client is registered. Connecting fails if the MCP server names another authorization server.</p>
                </div>
              )}
            </>
          )}
          <div className="md:col-span-2">
            <Button kind="primary" type="submit" disabled={action.busy || !form.name || !form.url}>Add connector</Button>
          </div>
        </form>
      </Panel>
    </div>
  );
};

export default ConnectorsTab;
