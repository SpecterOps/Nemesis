import { defineConfig, mergeConfig } from 'vitest/config';

import viteConfig from './vite.config.js';

// Unit tests run in Node; component tests opt into a DOM with a `// @vitest-environment jsdom` first line.
export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      include: ['src/**/*.test.{js,jsx}'],
      environment: 'node',
      setupFiles: ['src/test/setup.js'],
      restoreMocks: true,
    },
  }),
);
