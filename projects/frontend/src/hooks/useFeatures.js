import { useEffect, useState } from 'react';

import { apiFetch } from '@/utils/api';
import { featureLoader, NO_FEATURES } from '@/utils/features';

const loadFeatures = featureLoader(apiFetch);

/**
 * The deployment's optional features ({monitoring, llm, containerUploads}), read once per page load. Until they are known (and if they
 * can't be read) everything optional counts as absent, so nothing that needs it shows up and then disappears.
 * @returns {[import('@/utils/features').Features, boolean]} [features, loaded]
 */
export const useFeatures = () => {
  const [state, setState] = useState(/** @type {{features: import('@/utils/features').Features, loaded: boolean}} */ ({ features: NO_FEATURES, loaded: false }));

  useEffect(() => {
    let live = true;
    loadFeatures()
      .then((features) => live && setState({ features, loaded: true }))
      .catch((err) => {
        console.error('Error reading the deployment features:', err);
        if (live) setState({ features: NO_FEATURES, loaded: true });
      });
    return () => {
      live = false;
    };
  }, []);

  return [state.features, state.loaded];
};
