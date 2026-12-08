// src/components/ThemeProvider.jsx
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

/** @typedef {{ isDark: boolean, toggleTheme: () => void }} ThemeContextValue */

const ThemeContext = createContext(/** @type {ThemeContextValue | null} */ (null));

/** @returns {ThemeContextValue} */
export const useTheme = () => {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return context;
};

/** @param {{ children: import('react').ReactNode }} props */
export const ThemeProvider = ({ children }) => {
  const [isDark, setIsDark] = useState(() => {
    // Check local storage on initial load
    const savedTheme = localStorage.getItem('theme');
    if (savedTheme) {
      return savedTheme === 'dark';
    }
    // Default to dark instead of checking system preference
    return true;
  });

  useEffect(() => {
    // Update document class and local storage when theme changes
    if (isDark) {
      document.documentElement.classList.add('dark');
      localStorage.setItem('theme', 'dark');
    } else {
      document.documentElement.classList.remove('dark');
      localStorage.setItem('theme', 'light');
    }
  }, [isDark]);

  const toggleTheme = useCallback(() => {
    setIsDark(prev => !prev);
  }, []);

  const value = useMemo(() => ({ isDark, toggleTheme }), [isDark, toggleTheme]);

  return (
    <ThemeContext.Provider value={value}>
      {children}
    </ThemeContext.Provider>
  );
};
