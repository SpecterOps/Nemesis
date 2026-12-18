import { Bot } from 'lucide-react';
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { useFeatures } from '@/hooks/useFeatures';
import { reportFailure } from '@/utils/failure';
import { createChat } from './chatApi.js';
import { hasRefusalText, refusalText } from './chatMessages.js';

/**
 * "Ask the chatbot" about a file or a finding: starts a chat with that object as its context (the model is told its
 * kind and id, never its content) and opens it. Shown only to those who may chat in the active project, where the LLM
 * services run: the same rule as the Chatbot entry of the menu.
 * @param {{ kind: 'file' | 'finding', id: string | number, label?: string, className?: string }} props LABEL names the
 *   object in the chat's header (a file's name)
 */
const AskChatbotButton = ({ kind, id, label, className = '' }) => {
  const navigate = useNavigate();
  const { can } = useUser();
  const [{ llm }] = useFeatures();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));

  if (!llm || !can('assistants:Chat')) return null;

  const ask = async () => {
    setBusy(true);
    setFailure(null);
    try {
      const chat = await createChat({ context: { kind, id } });
      void navigate(`/chatbot/${encodeURIComponent(chat.id)}`, { state: label ? { contextLabel: label } : undefined });
    } catch (e) {
      const refusal = /** @type {{ name?: string, status?: number, code?: string, message: string }} */ (e);
      setFailure(hasRefusalText(refusal)
        ? { message: refusalText(refusal) }
        : reportFailure(e, "Couldn't start a chat"));
      setBusy(false);
    }
  };

  return (
    <>
      <button
        type="button"
        onClick={() => void ask()}
        disabled={busy}
        aria-busy={busy}
        className={`inline-flex items-center gap-2 bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-wait text-white px-4 py-1.5 rounded-lg transition-colors text-sm font-medium ${className}`}
      >
        <Bot className="w-4 h-4" aria-hidden="true" />
        {busy ? 'Starting chat...' : 'Ask the chatbot'}
      </button>
      {failure && <ErrorNotice message={failure.message} details={failure.details} onDismiss={() => setFailure(null)} />}
    </>
  );
};

export default AskChatbotButton;
