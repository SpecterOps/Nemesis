// Compact controls for the viewers' bottom status bar (VS Code style): plain text until hovered, native
// <select>/<button> underneath so they work with the keyboard and screen readers.

const ITEM = 'h-full px-2 inline-flex items-center gap-1 rounded-none hover:bg-gray-200 dark:hover:bg-gray-700 '
  + 'focus:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-blue-500';

/**
 * A status-bar dropdown, e.g. language or encoding.
 * @param {{label: string, value: string, options: Array<{value: string, label: string}>,
 *   onChange: (value: string) => void, title?: string}} props
 */
export const StatusSelect = ({ label, value, options, onChange, title }) => (
  <select
    aria-label={label}
    title={title ?? label}
    value={value}
    onChange={(e) => onChange(e.target.value)}
    className={`${ITEM} appearance-none bg-transparent cursor-pointer text-xs text-gray-700 dark:text-gray-300`}
  >
    {options.map(o => (
      <option key={o.value} value={o.value} className="bg-white dark:bg-gray-800 text-gray-900 dark:text-gray-100">
        {o.label}
      </option>
    ))}
  </select>
);

/**
 * A status-bar button, e.g. the word-wrap toggle.
 * @param {{children: import('react').ReactNode, onClick: () => void, title?: string, pressed?: boolean, disabled?: boolean}} props
 */
export const StatusButton = ({ children, onClick, title, pressed, disabled }) => (
  <button
    type="button"
    onClick={onClick}
    title={title}
    aria-pressed={pressed}
    disabled={disabled}
    className={`${ITEM} text-xs text-gray-700 dark:text-gray-300 disabled:opacity-60 disabled:cursor-default`}
  >
    {children}
  </button>
);

/** Text encodings the Text view can decode with. */
export const TEXT_ENCODINGS = [
  { value: 'utf-8', label: 'UTF-8' },
  { value: 'utf-16le', label: 'UTF-16 LE' },
  { value: 'utf-16be', label: 'UTF-16 BE' },
  { value: 'iso-8859-1', label: 'ISO-8859-1' },
  { value: 'ascii', label: 'ASCII' },
];

/**
 * Encoding picker for a status bar or toolbar.
 * @param {{value: string, onChange: (value: string) => void}} props
 */
export const EncodingSelect = ({ value, onChange }) => (
  <StatusSelect
    label="Text encoding"
    title="Text encoding used to decode the file"
    value={value}
    options={TEXT_ENCODINGS.some(e => e.value === value) ? TEXT_ENCODINGS : [...TEXT_ENCODINGS, { value, label: value.toUpperCase() }]}
    onChange={onChange}
  />
);
