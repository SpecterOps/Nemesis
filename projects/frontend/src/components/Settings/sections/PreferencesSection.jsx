import { SlidersHorizontal } from 'lucide-react';

import { labelClass, Panel } from '@/components/Access/shared';
import ThemeToggle from '@/components/ThemeToggle';

// The theme (saved in this browser)
const PreferencesSection = () => (
  <Panel icon={SlidersHorizontal} title="Preferences" description="Saved in this browser.">
    <div className="flex flex-col xl:flex-row xl:items-start gap-2 xl:gap-6">
      <div className="sm:w-64 shrink-0">
        <p className={labelClass}>Theme</p>
        <p className="text-xs text-gray-500 dark:text-gray-400">Light or dark</p>
      </div>
      <div className="flex-1 min-w-0"><ThemeToggle /></div>
    </div>
  </Panel>
);

export default PreferencesSection;
