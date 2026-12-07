import { Calendar, SlidersHorizontal } from 'lucide-react';
import { useState } from 'react';

import { Button, inputClass, labelClass, Panel, successClass } from '@/components/Access/shared';
import ThemeToggle from '@/components/ThemeToggle';
import Dialog from '@/components/ui/dialog';
import { useUser } from '@/contexts/UserContext';

/** @param {{ title: string, hint: string, htmlFor?: string, children: React.ReactNode }} props */
const Row = ({ title, hint, htmlFor = undefined, children }) => (
  <div className="flex flex-col xl:flex-row xl:items-start gap-2 xl:gap-6 py-4 first:pt-0 last:pb-0">
    <div className="sm:w-64 shrink-0">
      {htmlFor ? <label htmlFor={htmlFor} className={labelClass}>{title}</label> : <p className={labelClass}>{title}</p>}
      <p className="text-xs text-gray-500 dark:text-gray-400">{hint}</p>
    </div>
    <div className="flex-1 min-w-0">{children}</div>
  </div>
);

// The theme, and how long new uploads are kept (saved in this browser)
const PreferencesSection = () => {
  const { dataExpirationDays, dataExpirationDate, updateDataExpiration } = useUser();
  const [days, setDays] = useState(dataExpirationDays || '100');
  const [showDatePicker, setShowDatePicker] = useState(false);
  const [saved, setSaved] = useState('');

  /** @param {string} what */
  const flash = (what) => {
    setSaved(what);
    setTimeout(() => setSaved(''), 3000);
  };

  /** @param {import('react').FormEvent} e */
  const saveDays = (e) => {
    e.preventDefault();
    if (days) {
      updateDataExpiration(days, undefined);
      flash('expiration');
    }
  };

  /** @param {string} date */
  const pickDate = (date) => {
    updateDataExpiration(undefined, date);
    setDays('');
    setShowDatePicker(false);
    flash('expiration');
  };

  return (
    <Panel icon={SlidersHorizontal} title="Preferences" description="Saved in this browser">
      <div className="divide-y divide-gray-200 dark:divide-gray-700">
        <Row title="Theme" hint="Light or dark">
          <ThemeToggle />
        </Row>
        <Row title="Keep new uploads for" hint="A number of days, or until a date" htmlFor="pref-expiration-days">
          <form onSubmit={saveDays} className="flex flex-wrap gap-2">
            <input
              id="pref-expiration-days"
              type="number"
              min="1"
              value={days}
              onChange={(e) => setDays(e.target.value)}
              className={`${inputClass} w-32`}
              placeholder="100"
            />
            <Button kind="primary" type="submit" disabled={!days}>Set days</Button>
            <Button icon={Calendar} onClick={() => setShowDatePicker(true)}>
              {dataExpirationDate ? new Date(dataExpirationDate).toLocaleDateString() : 'Pick a date'}
            </Button>
          </form>
          {saved === 'expiration' && <p role="status" className={`${successClass} mt-1`}>Saved.</p>}
        </Row>
      </div>

      <Dialog open={showDatePicker} onOpenChange={setShowDatePicker}>
        <div className="space-y-4">
          <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Keep new uploads until</h2>
          <input
            type="datetime-local"
            className={inputClass}
            aria-label="Expiration date"
            value={dataExpirationDate || ''}
            onChange={(e) => pickDate(e.target.value)}
          />
        </div>
      </Dialog>
    </Panel>
  );
};

export default PreferencesSection;
