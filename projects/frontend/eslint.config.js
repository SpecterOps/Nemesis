import js from '@eslint/js';
import jsxA11y from 'eslint-plugin-jsx-a11y';
import react from 'eslint-plugin-react';
import reactHooks from 'eslint-plugin-react-hooks';
import globals from 'globals';

export default [
  {
    ignores: ['dist/', 'node_modules/', 'coverage/', 'public/', '**/*.ts', '**/*.tsx'],
  },
  js.configs.recommended,
  react.configs.flat.recommended,
  react.configs.flat['jsx-runtime'],
  reactHooks.configs.flat.recommended,
  jsxA11y.flatConfigs.recommended,
  {
    files: ['**/*.{js,jsx}'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      parserOptions: { ecmaFeatures: { jsx: true } },
      globals: { ...globals.browser },
    },
    settings: {
      react: { version: 'detect' },
    },
    rules: {
      // The project documents props with defaults/destructuring, not PropTypes
      'react/prop-types': 'off',
      // Requests to Nemesis carry the session token: use apiFetch (src/utils/api.js), which adds it
      'no-restricted-globals': [
        'error',
        { name: 'fetch', message: 'Use apiFetch from @/utils/api: it sends the session token.' },
      ],
      'no-restricted-properties': [
        'error',
        { object: 'window', property: 'fetch', message: 'Use apiFetch from @/utils/api: it sends the session token.' },
        { object: 'globalThis', property: 'fetch', message: 'Use apiFetch from @/utils/api: it sends the session token.' },
      ],
    },
  },
  {
    // Build/tool config files and node:test unit tests run under Node.
    files: ['*.config.js', '**/*.test.{js,jsx}'],
    languageOptions: {
      globals: { ...globals.node },
    },
    rules: {
      // Tests replace fetch to check what would be sent
      'no-restricted-globals': 'off',
      'no-restricted-properties': 'off',
    },
  },
];
