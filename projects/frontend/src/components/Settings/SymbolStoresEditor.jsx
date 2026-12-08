import { Plus, Save, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { reportFailure } from '@/utils/failure';

import {
  AUTH_TYPES,
  DELETE_STORE,
  INSERT_STORE,
  LIST_STORES,
  UPDATE_STORE,
  hasura,
  insertObject,
  storeHost,
  validateStore,
} from './symbolStores.js';

const INPUT =
  'w-full px-2 py-1 text-sm border border-gray-300 dark:border-gray-600 rounded bg-white dark:bg-gray-800 text-gray-900 dark:text-gray-100';
// Form values are strings (as inputs give them); priority is converted when saved
const EMPTY = { name: '', url: '', priority: '100', auth_type: 'none', secret: '', enabled: false };

/**
 * A symbol_stores row as LIST_STORES returns it
 * @typedef {{ name: string, url: string, enabled: boolean, priority: number, auth_type: string, has_secret: boolean,
 *   last_status: string | null, last_error: string | null, last_checked_at: string | null }} SymbolStore
 */

/** @type {Record<string, string>} */
const statusStyle = {
  found: 'text-green-700 dark:text-green-400',
  missing: 'text-gray-600 dark:text-gray-400',
  error: 'text-red-600 dark:text-red-400',
  blocked: 'text-amber-700 dark:text-amber-400',
};

/** @typedef {import('@/utils/failure').Failure} Failure */

/** @param {{ text?: string }} props */
const FieldError = ({ text }) => (text ? <ErrorNotice variant="field" message={text} className="mt-1" /> : null);

// One store: edit its URL, priority and authentication, enable/disable it, set or clear its secret, delete it
/** @param {{ store: SymbolStore, onSaved: (saved: SymbolStore) => void, onDeleted: (name: string) => void }} props */
const StoreRow = ({ store, onSaved, onDeleted }) => {
  const [draft, setDraft] = useState({
    url: store.url,
    priority: String(store.priority),
    auth_type: store.auth_type,
    secret: '',
  });
  const [errors, setErrors] = useState(/** @type {Record<string, string>} */ ({}));
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState(/** @type {Failure | null} */ (null));
  const [confirmDelete, setConfirmDelete] = useState(false);

  const changed =
    draft.url !== store.url || Number(draft.priority) !== store.priority || draft.auth_type !== store.auth_type || draft.secret;

  /** @param {string} context @param {() => Promise<void>} operation */
  const run = async (context, operation) => {
    setBusy(true);
    setFailure(null);
    try {
      await operation();
    } catch (error) {
      setFailure(reportFailure(error, context));
    } finally {
      setBusy(false);
    }
  };

  /** @param {{ enabled?: boolean, url?: string, priority?: number, auth_type?: string, auth_secret?: string | null }} changes */
  const save = (changes) =>
    run(`Couldn't save the symbol store ${store.name}`, async () => {
      const data = await hasura(UPDATE_STORE, { name: store.name, changes });
      onSaved(data.update_symbol_stores_by_pk);
      setDraft((d) => ({ ...d, secret: '' }));
    });

  const handleSave = () => {
    const found = validateStore({ url: draft.url, priority: draft.priority, auth_type: draft.auth_type });
    setErrors(found);
    if (Object.keys(found).length) return;
    /** @type {{ url: string, priority: number, auth_type: string, auth_secret?: string | null }} */
    const changes = { url: draft.url.trim().replace(/\/+$/, ''), priority: Number(draft.priority), auth_type: draft.auth_type };
    if (draft.auth_type === 'none') changes.auth_secret = null;
    else if (draft.secret) changes.auth_secret = draft.secret;
    void save(changes);
  };

  const handleDelete = () =>
    run(`Couldn't delete the symbol store ${store.name}`, async () => {
      await hasura(DELETE_STORE, { name: store.name });
      onDeleted(store.name);
    });

  return (
    <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-3 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-sm font-medium text-gray-900 dark:text-gray-100">
            <input
              type="checkbox"
              checked={store.enabled}
              disabled={busy}
              onChange={() => void save({ enabled: !store.enabled })}
              aria-label={`Enable ${store.name}`}
            />
            {store.name}
          </label>
          {store.last_status && (
            <span className={`text-xs ${statusStyle[store.last_status ?? ''] || ''}`} title={store.last_checked_at || ''}>
              last lookup: {store.last_status}
            </span>
          )}
        </div>
        {confirmDelete ? (
          <span className="flex items-center gap-2 text-sm">
            Delete {store.name}?
            <button type="button" onClick={() => void handleDelete()} disabled={busy} className="text-red-600 dark:text-red-400 font-medium">
              Delete
            </button>
            <button type="button" onClick={() => setConfirmDelete(false)} className="text-gray-600 dark:text-gray-400">
              Cancel
            </button>
          </span>
        ) : (
          <button
            type="button"
            onClick={() => setConfirmDelete(true)}
            className="text-gray-500 hover:text-red-600 dark:text-gray-400"
            aria-label={`Delete ${store.name}`}
          >
            <Trash2 className="w-4 h-4" />
          </button>
        )}
      </div>
      {store.last_error && (
        <p className={`text-xs break-words ${statusStyle[store.last_status ?? ''] || ''}`}>{store.last_error}</p>
      )}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-2">
        <div className="md:col-span-6">
          <input className={INPUT} value={draft.url} aria-label="URL" onChange={(e) => setDraft({ ...draft, url: e.target.value })} />
          <FieldError text={errors.url} />
        </div>
        <div className="md:col-span-2">
          <input
            className={INPUT}
            type="number"
            min="0"
            value={draft.priority}
            aria-label="Priority"
            title="Lower is tried first"
            onChange={(e) => setDraft({ ...draft, priority: e.target.value })}
          />
          <FieldError text={errors.priority} />
        </div>
        <div className="md:col-span-2">
          <select className={INPUT} value={draft.auth_type} aria-label="Authentication" onChange={(e) => setDraft({ ...draft, auth_type: e.target.value })}>
            {AUTH_TYPES.map((t) => (
              <option key={t} value={t}>{t === 'none' ? 'no auth' : t}</option>
            ))}
          </select>
        </div>
        <div className="md:col-span-2">
          {draft.auth_type !== 'none' && (
            <input
              className={INPUT}
              type="password"
              autoComplete="new-password"
              value={draft.secret}
              aria-label="Secret"
              placeholder={store.has_secret ? 'secret set (replace)' : draft.auth_type === 'basic' ? 'user:password' : 'token'}
              onChange={(e) => setDraft({ ...draft, secret: e.target.value })}
            />
          )}
        </div>
      </div>
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={handleSave}
          disabled={busy || !changed}
          className="inline-flex items-center gap-1 text-sm px-3 py-1 rounded bg-blue-600 hover:bg-blue-700 disabled:bg-gray-300 dark:disabled:bg-gray-700 text-white"
        >
          <Save className="w-3 h-3" /> Save
        </button>
        {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      </div>
    </div>
  );
};

// The symbol stores the decompiler service queries for PDBs (one symbol_stores row each)
const SymbolStoresEditor = () => {
  const [stores, setStores] = useState(/** @type {SymbolStore[] | null} */ (null));
  const [loadError, setLoadError] = useState(/** @type {Failure | null} */ (null));
  const [draft, setDraft] = useState(EMPTY);
  const [errors, setErrors] = useState(/** @type {Record<string, string>} */ ({}));
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState(/** @type {Failure | null} */ (null));

  useEffect(() => {
    let cancelled = false;
    hasura(LIST_STORES)
      .then((data) => {
        if (!cancelled) setStores(data.symbol_stores);
      })
      .catch((/** @type {unknown} */ error) => {
        if (!cancelled) setLoadError(reportFailure(error, "Couldn't load the symbol stores"));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  /** @param {SymbolStore[]} list */
  const sortStores = (list) => [...list].sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));

  const handleAdd = async () => {
    const found = validateStore(draft, (stores || []).map((s) => s.name));
    setErrors(found);
    if (Object.keys(found).length) return;
    setAdding(true);
    setAddError(null);
    try {
      const data = await hasura(INSERT_STORE, { object: insertObject(draft) });
      setStores((list) => sortStores([...(list || []), data.insert_symbol_stores_one]));
      setDraft(EMPTY);
    } catch (error) {
      setAddError(reportFailure(error, "Couldn't add the symbol store"));
    } finally {
      setAdding(false);
    }
  };

  if (loadError) {
    return <ErrorNotice variant="banner" message={loadError.message} details={loadError.details} />;
  }
  if (!stores) return <p className="text-sm text-gray-500 dark:text-gray-400">Loading…</p>;

  const hosts = [...new Set(stores.filter((s) => s.enabled).map((s) => storeHost(s.url)).filter(Boolean))];

  return (
    <div className="space-y-4">
      <p className="text-sm text-gray-600 dark:text-gray-400">
        Stores are tried in priority order (lowest first) when a PE is decompiled with &quot;Resolve symbols&quot;. A
        store learns the PDB name and GUID of each binary it is asked about, so enable only stores you trust. Nemesis
        reaches them through the egress proxy: their hosts must be in <code>EGRESS_PROXY_SYMBOLS_ALLOW</code>
        {hosts.length > 0 && <> (enabled now: <code>{hosts.join(',')}</code>)</>}, then restart Nemesis.
      </p>
      {stores.length === 0 && <p className="text-sm text-gray-500 dark:text-gray-400">No symbol stores yet.</p>}
      {stores.map((store) => (
        <StoreRow
          key={store.name}
          store={store}
          onSaved={(saved) => setStores((list) => sortStores((list || []).map((s) => (s.name === saved.name ? saved : s))))}
          onDeleted={(name) => setStores((list) => (list || []).filter((s) => s.name !== name))}
        />
      ))}
      <div className="border border-dashed border-gray-300 dark:border-gray-600 rounded-lg p-3 space-y-2">
        <p className="text-sm font-medium text-gray-900 dark:text-gray-100">Add a store</p>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2">
          <div className="md:col-span-3">
            <input className={INPUT} placeholder="Name" aria-label="New store name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            <FieldError text={errors.name} />
          </div>
          <div className="md:col-span-5">
            <input className={INPUT} placeholder="https://msdl.microsoft.com/download/symbols" aria-label="New store URL" value={draft.url} onChange={(e) => setDraft({ ...draft, url: e.target.value })} />
            <FieldError text={errors.url} />
          </div>
          <div className="md:col-span-2">
            <input className={INPUT} type="number" min="0" aria-label="New store priority" title="Lower is tried first" value={draft.priority} onChange={(e) => setDraft({ ...draft, priority: e.target.value })} />
            <FieldError text={errors.priority} />
          </div>
          <div className="md:col-span-2">
            <select className={INPUT} aria-label="New store authentication" value={draft.auth_type} onChange={(e) => setDraft({ ...draft, auth_type: e.target.value })}>
              {AUTH_TYPES.map((t) => (
                <option key={t} value={t}>{t === 'none' ? 'no auth' : t}</option>
              ))}
            </select>
          </div>
          {draft.auth_type !== 'none' && (
            <div className="md:col-span-5">
              <input
                className={INPUT}
                type="password"
                autoComplete="new-password"
                aria-label="New store secret"
                placeholder={draft.auth_type === 'basic' ? 'user:password' : 'token'}
                value={draft.secret}
                onChange={(e) => setDraft({ ...draft, secret: e.target.value })}
              />
            </div>
          )}
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
            <input type="checkbox" checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />
            Enabled
          </label>
          <button
            type="button"
            onClick={() => void handleAdd()}
            disabled={adding}
            className="inline-flex items-center gap-1 text-sm px-3 py-1 rounded bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 text-white"
          >
            <Plus className="w-3 h-3" /> Add
          </button>
          {addError && <ErrorNotice message={addError.message} details={addError.details} />}
        </div>
      </div>
    </div>
  );
};

export default SymbolStoresEditor;
