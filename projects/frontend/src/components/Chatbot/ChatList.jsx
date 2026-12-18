import { MessageSquare, Plus, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';

import { Button, useConfirm } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { reportFailure } from '@/utils/failure';
import { deleteChat, listChats } from './chatApi.js';
import { refusalText } from './chatMessages.js';

/** @import { ChatSummary } from './chatApi.js' */
/** @import { Failure } from '@/utils/failure' */

/** How many chats a page of the list holds */
export const PAGE_SIZE = 30;

/** @param {ChatSummary} chat */
const chatTitle = (chat) => chat.title.trim() || 'New chat';

/**
 * The user's chats in the active project, the most recently used first, with the one open marked. Reloads when the
 * project changes or REFRESH does (the page raises it after a chat is created or answered).
 * @param {{ projectId: string, activeId: string | undefined, refresh: number, onNew: () => void,
 *   onDeleted: (id: string) => void }} props
 */
const ChatList = ({ projectId, activeId, refresh, onNew, onDeleted }) => {
  const { ask, dialog } = useConfirm();
  const [chats, setChats] = useState(/** @type {ChatSummary[]} */ ([]));
  // The list as last set, for the loads that start from it (a reload covers as many chats as are shown)
  const listed = useRef(/** @type {ChatSummary[]} */ ([]));
  const commit = useCallback((/** @type {ChatSummary[]} */ next) => {
    listed.current = next;
    setChats(next);
  }, []);
  const [more, setMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  const [busyId, setBusyId] = useState(/** @type {string | null} */ (null));
  // The loads in flight are told apart: only the latest one may set the list
  const loadId = useRef(0);

  // Load COUNT chats from OFFSET; APPEND adds them to the list, else they replace it
  const load = useCallback(async (/** @type {{ append: boolean, offset: number, count: number }} */ { append, offset, count }) => {
    loadId.current += 1;
    const mine = loadId.current;
    setLoading(true);
    try {
      const page = await listChats({ limit: count, offset });
      if (mine !== loadId.current) return;
      const current = listed.current;
      commit(append ? [...current, ...page.filter((c) => !current.some((o) => o.id === c.id))] : page);
      setMore(page.length === count);
      setError(null);
    } catch (e) {
      if (mine === loadId.current) setError(reportFailure(e, "Couldn't load your chats"));
    } finally {
      if (mine === loadId.current) setLoading(false);
    }
  }, [commit]);

  // A refresh reloads as many chats as are shown, so a chat that moved up the list doesn't hide the ones paged in; a
  // new project starts from its first page, with nothing of the last one's chats left while they load
  const listedProject = useRef(projectId);
  useEffect(() => {
    const sameProject = listedProject.current === projectId;
    listedProject.current = projectId;
    if (!sameProject) {
      commit([]);
      setMore(false);
    }
    void load({ append: false, offset: 0, count: sameProject ? Math.max(PAGE_SIZE, listed.current.length) : PAGE_SIZE });
  }, [projectId, refresh, load, commit]);

  /** @param {ChatSummary} chat */
  const remove = async (chat) => {
    const confirmed = await ask({
      title: 'Delete this chat?',
      message: `"${chatTitle(chat)}" and its messages are deleted for good.`,
      confirmLabel: 'Delete',
    });
    if (!confirmed) return;
    setBusyId(chat.id);
    try {
      await deleteChat(chat.id);
      commit(listed.current.filter((c) => c.id !== chat.id));
      setError(null);
      onDeleted(chat.id);
    } catch (e) {
      const refusal = /** @type {{ status?: number, code?: string, message: string }} */ (e);
      if (refusal.code === 'turn_in_progress') setError({ message: refusalText(refusal) });
      else if (refusal.code === 'not_found') {
        // Gone already (deleted elsewhere, or kept too long): the list just forgets it
        commit(listed.current.filter((c) => c.id !== chat.id));
        onDeleted(chat.id);
      } else setError(reportFailure(e, "Couldn't delete the chat"));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <nav aria-label="Your chats" className="flex flex-col min-h-0 h-full">
      <div className="mb-3 shrink-0">
        <Button kind="primary" icon={Plus} onClick={onNew} className="w-full">New chat</Button>
      </div>
      {error && <ErrorNotice className="mb-2 shrink-0" message={error.message} details={error.details} onDismiss={() => setError(null)} />}
      <ul className="flex-1 min-h-0 overflow-y-auto space-y-1 pr-1">
        {chats.map((chat) => {
          const active = chat.id === activeId;
          return (
            <li key={chat.id} className="group relative">
              <Link
                to={`/chatbot/${encodeURIComponent(chat.id)}`}
                aria-current={active ? 'page' : undefined}
                className={`flex items-start gap-2 rounded-md px-2 py-2 pr-9 text-sm transition-colors ${active
                  ? 'bg-blue-50 dark:bg-blue-900/30 text-blue-800 dark:text-blue-200'
                  : 'text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800'}`}
              >
                <MessageSquare className="w-4 h-4 mt-0.5 shrink-0 opacity-60" aria-hidden="true" />
                <span className="min-w-0">
                  <span className="block truncate">{chatTitle(chat)}</span>
                  <span className="block text-xs text-gray-500 dark:text-gray-400">{new Date(chat.updated_at).toLocaleString()}</span>
                </span>
              </Link>
              <button
                type="button"
                aria-label={`Delete chat ${chatTitle(chat)}`}
                title="Delete this chat"
                disabled={busyId === chat.id}
                onClick={() => void remove(chat)}
                className="absolute right-1 top-2 rounded p-1 text-gray-400 opacity-0 hover:text-red-600 focus:opacity-100 group-hover:opacity-100 disabled:opacity-40 dark:hover:text-red-400"
              >
                <Trash2 className="w-4 h-4" aria-hidden="true" />
              </button>
            </li>
          );
        })}
        {!loading && !error && chats.length === 0 && (
          <li className="px-2 py-2 text-sm text-gray-500 dark:text-gray-400">No chats in this project yet.</li>
        )}
        {loading && chats.length === 0 && <li className="px-2 py-2 text-sm text-gray-500 dark:text-gray-400">Loading chats...</li>}
      </ul>
      {more && (
        <div className="pt-2 shrink-0">
          <Button size="sm" disabled={loading} onClick={() => void load({ append: true, offset: chats.length, count: PAGE_SIZE })} className="w-full">
            {loading ? 'Loading...' : 'Show more'}
          </Button>
        </div>
      )}
      {dialog}
    </nav>
  );
};

export default ChatList;
