// src/contexts/UserContext.jsx
import { createContext, useContext, useEffect, useState } from 'react';
import { msUntilDatePasses, normalizeExpiration } from '@/utils/dataExpiration';

const UserContext = createContext(null);

// localStorage can throw (blocked site data, some private modes); the app still works with in-memory values
const readStored = (key) => {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
};

export const UserProvider = ({ children }) => {
  const [username, setUsername] = useState(() => readStored('username') || '');
  const [project, setProject] = useState(() => readStored('project') || '');
  // { days, date }: exactly one is set and valid (see utils/dataExpiration), so consumers never see NaN, an empty
  // setting or a past date, including values left in localStorage by an older build or a date that has passed
  const [dataExpiration, setDataExpiration] = useState(() =>
    normalizeExpiration({ days: readStored('dataExpirationDays'), date: readStored('dataExpirationDate') })
  );
  const { days: dataExpirationDays, date: dataExpirationDate } = dataExpiration;

  useEffect(() => {
    try {
      localStorage.setItem('username', username);
      localStorage.setItem('project', project);
      localStorage.setItem('dataExpirationDays', dataExpirationDays);
      localStorage.setItem('dataExpirationDate', dataExpirationDate);
    } catch {
      // Not persisted; the in-memory values still apply
    }
  }, [username, project, dataExpirationDays, dataExpirationDate]);

  // A fixed date stops being valid once it passes: switch back to the default days then, so uploads made after
  // that never get an expiration in the past
  useEffect(() => {
    const delay = msUntilDatePasses(dataExpirationDate);
    if (delay === null) return undefined;
    const timer = setTimeout(() => {
      setDataExpiration((current) => normalizeExpiration(current));
    }, delay);
    return () => clearTimeout(timer);
  }, [dataExpiration, dataExpirationDate]);

  const updateUser = (newUsername, newProject) => {
    if (newUsername) setUsername(newUsername);
    if (newProject) setProject(newProject);
  };

  // Sets either a number of days or a fixed date (they are mutually exclusive). An invalid value (cleared picker,
  // NaN, 0 or negative days, a past date) falls back to the default number of days.
  const updateDataExpiration = (days, date) => {
    if (days !== undefined) {
      setDataExpiration(normalizeExpiration({ days, date: '' }));
    } else if (date !== undefined) {
      setDataExpiration(normalizeExpiration({ days: '', date }));
    }
  };

  return (
    <UserContext.Provider
      value={{
        username,
        project,
        dataExpirationDays,
        dataExpirationDate,
        updateUser,
        updateDataExpiration
      }}
    >
      {children}
    </UserContext.Provider>
  );
};

export const useUser = () => {
  const context = useContext(UserContext);
  if (!context) {
    throw new Error('useUser must be used within a UserProvider');
  }
  return context;
};

export default UserContext;
