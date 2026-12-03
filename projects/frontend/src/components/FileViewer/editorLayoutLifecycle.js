/**
 * Keeps a Monaco editor laid out: on window resize, when its container (or the container's parent, e.g. a tab
 * panel) changes size or attributes, and once shortly after mount; `schedule()` queues another coalesced delayed
 * layout (e.g. after new content). Nothing lays out a disposed, detached or stale (`isCurrent() === false`) editor,
 * and `dispose()` (also run when Monaco disposes the editor) releases the listener, observers and timer.
 * @param {any} editor Monaco editor instance
 * @param {{isCurrent?: () => boolean, target?: any, ResizeObserverClass?: any, MutationObserverClass?: any,
 *   setTimer?: (fn: () => void, ms: number) => any, clearTimer?: (id: any) => void, onDisposed?: () => void}} [options]
 * @returns {{schedule: () => void, dispose: () => void}}
 */
export function createEditorLayoutLifecycle(editor, {
  isCurrent = () => true,
  target = globalThis.window,
  ResizeObserverClass = globalThis.ResizeObserver,
  MutationObserverClass = globalThis.MutationObserver,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
  onDisposed = () => {},
} = {}) {
  let active = true;
  let timer = null;
  let resizeObserver;
  let mutationObserver;
  let editorDisposal;
  const layout = () => {
    if (!active || !isCurrent()) return;
    const node = editor.getDomNode();
    if (node && node.isConnected !== false) editor.layout();
  };
  const schedule = () => {
    if (!active) return;
    if (timer !== null) clearTimer(timer);
    timer = setTimer(() => { timer = null; layout(); }, 100);
  };
  const dispose = () => {
    if (!active) return;
    active = false;
    if (timer !== null) clearTimer(timer);
    timer = null;
    target?.removeEventListener('resize', layout);
    resizeObserver?.disconnect();
    mutationObserver?.disconnect();
    editorDisposal?.dispose();
    onDisposed();
  };
  try {
    target?.addEventListener('resize', layout);
    const container = editor.getDomNode()?.parentElement;
    if (container && ResizeObserverClass) {
      resizeObserver = new ResizeObserverClass(layout);
      resizeObserver.observe(container);
      if (container.parentElement) resizeObserver.observe(container.parentElement);
    }
    if (container?.parentElement && MutationObserverClass) {
      mutationObserver = new MutationObserverClass(layout);
      mutationObserver.observe(container.parentElement, { attributes: true });
    }
    editorDisposal = editor.onDidDispose?.(dispose);
    schedule();
  } catch (error) {
    dispose();
    throw error;
  }
  return { schedule, dispose };
}
