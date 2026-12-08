// Server-side (Hasura) filter/sort builders for the Findings list. Plain JS with no React or alias
// imports so it can be unit-checked from node.
import { escapeLike } from '../../utils/likePattern.js';
import { TRIAGE_ENTRY_FIELDS } from './triageSource.js';

// Escape LIKE metacharacters so the search text matches literally (e.g. "C:\Users", "file_1")
export { escapeLike };

export const FINDINGS_PAGE_SIZE = 100;

// A finding row as the list fetches it (and the modal, plus `data`): only what is shown, with its latest triage
// entry, including the MCP action that wrote it (action_id)
export const FINDING_ROW_FIELDS = `
  finding_id
  finding_name
  object_id
  origin_type
  origin_name
  category
  severity
  created_at
  files_enriched { path agent_id source magic_type }
  finding_triage_histories(order_by: {timestamp: desc}, limit: 1) { ${TRIAGE_ENTRY_FIELDS} }`;

export const ALL_CATEGORIES = [
  'credential', 'extracted_hash', 'extracted_data', 'vulnerability', 'yara_match', 'pii', 'misc', 'informational',
];
export const ALL_SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];
export const DEFAULT_TRIAGE_STATE = 'untriaged_and_actionable';
export const TRIAGE_STATES = [
  'untriaged_and_actionable', 'all', 'untriaged', 'triaged', 'true_positive', 'false_positive', 'needs_review',
];
export const TRIAGE_SOURCES = ['all', 'automated', 'mcp', 'human'];
export const SORT_COLUMNS = ['severity', 'created_at', 'finding_name', 'category', 'origin_name', 'file_path', 'triage_value'];

/** @typedef {import('../../hooks/pagedList.js').BoolExp} BoolExp */

/** @type {Record<string, { _gte?: number, _lte?: number }>} */
const SEVERITY_RANGES = {
  critical: { _gte: 9 },
  high: { _gte: 7, _lte: 8 },
  medium: { _gte: 4, _lte: 6 },
  low: { _gte: 2, _lte: 3 },
  informational: { _lte: 1 },
};

// findings.triage_id / triage_value / triage_automated always describe the latest triage entry (a
// database trigger maintains them), so triage filters are plain column conditions, no history joins.
const UNTRIAGED = { triage_id: { _is_null: true } };
const TRIAGED = { triage_id: { _is_null: false } };
const AUTOMATED = { triage_automated: { _eq: true } };
const HUMAN = { _and: [TRIAGED, { triage_automated: { _eq: false } }] };
// The latest entry came through the MCP server (an AI client's triage_finding): it names the MCP action that wrote
// it. MCP entries are automated too, so 'automated' includes them; this follows findings.triage_id to that entry.
const MCP = { findings_triage_history: { action_id: { _is_null: false } } };

/**
 * @param {string | null | undefined} state
 * @returns {BoolExp | null}
 */
export const triageStateCondition = (state) => {
  switch (state) {
    case 'untriaged':
      return UNTRIAGED;
    case 'triaged':
      return TRIAGED;
    case 'untriaged_and_actionable':
      // Untriaged, or the latest triage is an automated true_positive / needs_review
      return { _or: [UNTRIAGED, { _and: [AUTOMATED, { triage_value: { _in: ['true_positive', 'needs_review'] } }] }] };
    case 'true_positive':
    case 'false_positive':
    case 'needs_review':
      return { triage_value: { _eq: state } };
    default:
      return null;
  }
};

/**
 * @param {string | null | undefined} source
 * @returns {BoolExp | null}
 */
export const triageSourceCondition = (source) => {
  if (source === 'automated') return AUTOMATED;
  if (source === 'mcp') return MCP;
  if (source === 'human') return HUMAN;
  return null;
};

/**
 * @param {{ categories?: string[], severities?: string[], search?: string, triageState?: string | null,
 *   triageSource?: string | null, objectId?: string }} filters
 * @returns {BoolExp}
 */
export const buildFindingsWhere = ({ categories, severities, search, triageState, triageSource, objectId }) => {
  /** @type {BoolExp[]} */
  const and = [];
  if (categories && categories.length > 0 && categories.length < ALL_CATEGORIES.length) {
    and.push({ category: { _in: categories } });
  }
  if (severities && severities.length > 0 && severities.length < ALL_SEVERITIES.length) {
    const ranges = severities.filter((s) => SEVERITY_RANGES[s]).map((s) => ({ severity: SEVERITY_RANGES[s] }));
    and.push(ranges.length === 1 ? ranges[0] : { _or: ranges });
  }
  if (search) {
    const pattern = `%${escapeLike(search)}%`;
    and.push({
      _or: [
        { finding_name: { _ilike: pattern } },
        { category: { _ilike: pattern } },
        { origin_name: { _ilike: pattern } },
        { file_path: { _ilike: pattern } },
      ],
    });
  }
  if (objectId) {
    // object_id is a uuid: an invalid value can't match anything (and would make Hasura error)
    const valid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(objectId.trim());
    and.push(valid ? { object_id: { _eq: objectId.trim() } } : { finding_id: { _is_null: true } });
  }
  const triage = triageStateCondition(triageState);
  if (triage) and.push(triage);
  const source = triageSourceCondition(triageSource);
  if (source) and.push(source);
  return and.length === 0 ? {} : and.length === 1 ? and[0] : { _and: and };
};

/**
 * Order-by list for a sort column; always ends with finding_id so paging is stable
 * @param {string | null | undefined} column
 * @param {string | null | undefined} direction
 */
export const buildFindingsOrderBy = (column, direction) => {
  const dir = direction === 'asc' ? 'asc' : 'desc';
  const tie = { finding_id: dir };
  switch (column) {
    case 'severity':
    case 'finding_name':
    case 'category':
    case 'origin_name':
      return [{ [column]: dir }, tie];
    case 'file_path':
      return [{ file_path: dir }, tie];
    case 'triage_value':
      // Untriaged ('' in the old client-side sort) first when ascending, last when descending
      return [{ triage_value: dir === 'asc' ? 'asc_nulls_first' : 'desc_nulls_last' }, tie];
    case 'created_at':
    default:
      return [{ created_at: dir }, tie];
  }
};

// Would a finding still match the triage filters after the current user triages it with `value`?
// (A human triage becomes the latest entry, so this is exact.) Used to drop rows optimistically.
/**
 * @param {string} value
 * @param {string | null | undefined} triageState
 * @param {string | null | undefined} triageSource
 */
export const matchesAfterHumanTriage = (value, triageState, triageSource) => {
  if (triageSource === 'automated' || triageSource === 'mcp') return false;
  switch (triageState) {
    case 'untriaged':
    case 'untriaged_and_actionable':
      return false;
    case 'true_positive':
    case 'false_positive':
    case 'needs_review':
      return value === triageState;
    default:
      return true;
  }
};
