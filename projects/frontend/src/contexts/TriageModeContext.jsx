import { createContext, useCallback, useContext, useMemo, useState } from 'react';

/**
 * @typedef {object} TriageModeContextValue
 * @property {boolean} isTriageMode
 * @property {import('react').Dispatch<import('react').SetStateAction<boolean>>} setIsTriageMode
 * @property {Record<string, number>} selectedIndices selected row index per list
 * @property {import('react').Dispatch<import('react').SetStateAction<Record<string, number>>>} setSelectedIndices
 */

const TriageModeContext = createContext(/** @type {TriageModeContextValue | null} */ (null));

/** @param {{ children: import('react').ReactNode }} props */
export const TriageModeProvider = ({ children }) => {
  const [isTriageMode, setIsTriageMode] = useState(false);
  // Selected row index per list (e.g. 'files', 'findings') so switching pages doesn't carry
  // one list's index over to another
  const [selectedIndices, setSelectedIndices] = useState(/** @type {Record<string, number>} */ ({}));
  const value = useMemo(
    () => ({ isTriageMode, setIsTriageMode, selectedIndices, setSelectedIndices }),
    [isTriageMode, selectedIndices]
  );

  return (
    <TriageModeContext.Provider value={value}>
      {children}
    </TriageModeContext.Provider>
  );
};

/**
 * Triage mode, and the selected row of one list (-1 for none).
 * @param {string} [list] which list's selection, e.g. 'files' or 'findings'
 * @returns {{ isTriageMode: boolean, setIsTriageMode: import('react').Dispatch<import('react').SetStateAction<boolean>>, selectedIndex: number, setSelectedIndex: (value: number | ((current: number) => number)) => void }}
 */
export const useTriageMode = (list = 'default') => {
  const context = useContext(TriageModeContext);
  if (!context) throw new Error('useTriageMode must be used within a TriageModeProvider');
  const { isTriageMode, setIsTriageMode, selectedIndices, setSelectedIndices } = context;
  const selectedIndex = selectedIndices[list] ?? -1;

  const setSelectedIndex = useCallback((/** @type {number | ((current: number) => number)} */ value) => {
    setSelectedIndices(prev => {
      const current = prev[list] ?? -1;
      const next = typeof value === 'function' ? value(current) : value;
      return next === current ? prev : { ...prev, [list]: next };
    });
  }, [list, setSelectedIndices]);

  return { isTriageMode, setIsTriageMode, selectedIndex, setSelectedIndex };
};
