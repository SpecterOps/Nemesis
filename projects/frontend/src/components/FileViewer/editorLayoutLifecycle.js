/**
 * ResizeObserver / MutationObserver as used here (swapped for fakes in tests)
 * @template [O=never] observe()'s options
 * @typedef {{observe(node: Element, options?: O): void, disconnect(): void}} LayoutObserver
 */

/**
 * The parts of a Monaco editor used here
 * @typedef {Pick<import('monaco-editor').editor.IStandaloneCodeEditor, 'getDomNode' | 'layout' | 'onDidDispose'>} LayoutEditor
 * Where resize is listened for (the window)
 * @typedef {{addEventListener(type: 'resize', listener: () => void): void,
 *   removeEventListener(type: 'resize', listener: () => void): void}} ResizeTarget
 */

/**
 * Keeps a Monaco editor laid out: on window resize, when its container (or the container's parent, e.g. a tab
 * panel) changes size or attributes, and once shortly after mount; `schedule()` queues another coalesced delayed
 * layout (e.g. after new content). Nothing lays out a disposed, detached or stale (`isCurrent() === false`) editor,
 * and `dispose()` (also run when Monaco disposes the editor) releases the listener, observers and timer.
 * @param {LayoutEditor} editor
 * @param {{isCurrent?: () => boolean, target?: ResizeTarget,
 *   ResizeObserverClass?: new (callback: () => void) => LayoutObserver,
 *   MutationObserverClass?: new (callback: () => void) => LayoutObserver<{attributes: boolean}>,
 *   setTimer?: (fn: () => void, ms: number) => unknown,
 *   clearTimer?: (id: any) => void, onDisposed?: () => void}} [options] clearTimer takes `any`: clearTimeout's id
 *   type differs between the DOM (number) and Node (Timeout) typings, and fakes use their own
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
  /** @type {unknown} whatever setTimer returns, null when none is pending */
  let timer = null;
  /** @type {LayoutObserver | undefined} */
  let resizeObserver;
  /** @type {LayoutObserver<{attributes: boolean}> | undefined} */
  let mutationObserver;
  /** @type {{dispose(): void} | undefined} */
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
