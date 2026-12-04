import { useState } from 'react';

import { apiJson } from '@/utils/api';
import { connectorOutcome, isWebUrl } from '@/utils/connectorOutcome';

import { Button, ErrorNote, formatDate, inputClass, useAction, useRows } from './shared';

// The outcome of a connection made at another server arrives in the URL fragment: read once, then removed
const takeOutcome = () => {
  const outcome = connectorOutcome(window.location.hash);
  if (outcome) window.history.replaceState(null, '', window.location.pathname);
  return outcome;
};

const kindNote = {
  mcp_oauth: 'You approve access at the server.',
  static_bearer: 'You paste a token of yours for the server.',
};

// The caller's own connections to the connectors an administrator has set up
const Connections = () => {
  const connectors = useRows('/api/connectors');
  const [outcome] = useState(takeOutcome);
  const [pasting, setPasting] = useState(/** @type {string | null} */ (null));
  const [token, setToken] = useState('');
  const action = useAction();

  const connect = (connector) =>
    action.run(async () => {
      if (connector.kind === 'static_bearer') {
        await apiJson(`/api/connectors/${connector.id}/connect`, { method: 'POST', body: { token } });
        setPasting(null);
        setToken('');
        await connectors.reload();
        return;
      }
      const started = await apiJson(`/api/connectors/${connector.id}/connect`, { method: 'POST', body: {} });
      if (!isWebUrl(started.authorization_url)) throw new Error('The server gave no usable page to approve access on.');
      window.location.assign(started.authorization_url);
    });

  const disconnect = (connector) =>
    action.run(async () => {
      await apiJson(`/api/connectors/${connector.id}/connection`, { method: 'DELETE' });
      await connectors.reload();
    });

  const usable = connectors.rows.filter((c) => c.enabled);

  return (
    <div className="space-y-3">
      <p className="text-sm text-gray-600 dark:text-gray-400">
        Other systems the chatbot can use as you. It gets a system&apos;s tools only while you are connected to it, and that
        system applies your own access there. What those tools return is read by the chatbot along with Nemesis data.
      </p>
      <ErrorNote>{action.error || connectors.error || outcome?.error}</ErrorNote>
      {outcome?.connected && (
        <p role="status" className="text-sm text-green-700 dark:text-green-400">Connected to {outcome.connected}.</p>
      )}
      {usable.length === 0 && !connectors.loading && (
        <p className="text-sm text-gray-600 dark:text-gray-400">No connectors have been set up.</p>
      )}
      <ul className="divide-y dark:divide-gray-700">
        {usable.map((c) => (
          <li key={c.id} className="py-3 space-y-2">
            <div className="flex items-start justify-between gap-4">
              <div className="text-sm text-gray-900 dark:text-gray-100 min-w-0">
                <div className="font-medium">{c.name}</div>
                <div className="text-gray-500 dark:text-gray-400 break-all">{c.url}</div>
                {c.description && <div>{c.description}</div>}
                <div className="text-xs text-gray-500 dark:text-gray-400">
                  {c.connected ? `Connected ${formatDate(c.connected_at)}` : `Not connected. ${kindNote[c.kind] ?? ''}`}
                </div>
              </div>
              <div className="flex gap-2 shrink-0">
                {c.connected && <Button kind="danger" disabled={action.busy} onClick={() => disconnect(c)}>Disconnect</Button>}
                {c.kind === 'static_bearer'
                  ? <Button disabled={action.busy} onClick={() => { setPasting(pasting === c.id ? null : c.id); setToken(''); }}>{c.connected ? 'Replace token' : 'Connect'}</Button>
                  : <Button kind={c.connected ? 'plain' : 'primary'} disabled={action.busy} onClick={() => connect(c)}>{c.connected ? 'Connect again' : 'Connect'}</Button>}
              </div>
            </div>
            {pasting === c.id && (
              <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); connect(c); }}>
                <input
                  type="password"
                  autoComplete="off"
                  aria-label={`Your token for ${c.name}`}
                  placeholder={`Your token for ${c.name}`}
                  value={token}
                  onChange={(e) => setToken(e.target.value.trim())}
                  className={inputClass}
                  required
                />
                <Button kind="primary" type="submit" disabled={action.busy || !token}>Save</Button>
              </form>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
};

export default Connections;
