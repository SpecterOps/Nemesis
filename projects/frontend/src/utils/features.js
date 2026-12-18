// The optional parts this deployment runs (GET /api/system/features): monitoring (Grafana; --monitoring), the LLM
// services (agents, chatbot, LiteLLM, Phoenix; --llm) and container uploads: containerUploads is on while either way
// to submit a container is (the mounted folder, ENABLE_MOUNTED_CONTAINERS, or the API, ENABLE_CONTAINER_UPLOAD_API).
// Pages hide what isn't there; the API refuses it anyway.

/** @typedef {{ monitoring: boolean, llm: boolean, containerUploads: boolean }} Features */

/** @type {Readonly<Features>} */
export const NO_FEATURES = Object.freeze({ monitoring: false, llm: false, containerUploads: false });

/** The tools' paths each feature brings (the Help page lists only these, of the conditional ones). */
/** @type {Readonly<Record<string, keyof Features>>} */
export const FEATURE_PATHS = Object.freeze({ '/grafana': 'monitoring', '/llm': 'llm', '/phoenix': 'llm' });

/**
 * Whether FEATURES has what the tool at PATH needs (paths no feature brings are always there).
 * @param {Features} features
 * @param {string} path
 */
export const hasToolFor = (features, path) => {
  const feature = Object.entries(FEATURE_PATHS).find(([prefix]) => path === prefix || path.startsWith(`${prefix}/`))?.[1];
  return !feature || Boolean(features[feature]);
};

/**
 * Reads the features once per page load (FETCH: apiFetch). A failed read isn't kept: the next caller asks again.
 * @param {(url: string) => Promise<{ ok: boolean, status?: number, json: () => Promise<unknown> }>} fetch
 * @returns {() => Promise<Features>}
 */
export const featureLoader = (fetch) => {
  /** @type {Promise<Features> | null} */
  let pending = null;
  return () => {
    pending ??= (async () => {
      const response = await fetch('/api/system/features');
      if (!response.ok) throw new Error(`features: ${response.status}`);
      const data = /** @type {{ monitoring?: unknown, llm?: unknown, mounted_containers?: unknown, container_upload_api?: unknown }} */ (await response.json());
      return {
        monitoring: data.monitoring === true,
        llm: data.llm === true,
        containerUploads: data.mounted_containers === true || data.container_upload_api === true,
      };
    })().catch((err) => {
      pending = null;
      throw err;
    });
    return pending;
  };
};
