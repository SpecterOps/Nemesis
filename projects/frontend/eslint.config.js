import js from '@eslint/js';
import jsxA11y from 'eslint-plugin-jsx-a11y';
import noUnsanitized from 'eslint-plugin-no-unsanitized';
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
  // The UI shows attacker-controlled file content: flag innerHTML-style sinks that could run it
  noUnsanitized.configs.recommended,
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
      // A component defined inside another is a new type each render: React remounts it, losing its state
      'react/no-unstable-nested-components': 'error',
      // Index keys attach state and DOM to the wrong item when a list is reordered, filtered or prepended
      'react/no-array-index-key': 'error',
      // A context value built in render is new each time and re-renders every consumer
      'react/jsx-no-constructed-context-values': 'error',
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
      // Markdown shown here may be written by a model steered by a collected file: render it only through
      // SafeMarkdown, which blocks external images and unsafe links (and allows no raw-HTML plugin)
      'no-restricted-imports': [
        'error',
        {
          paths: [{ name: 'react-markdown', message: 'Render markdown with @/components/shared/SafeMarkdown.' }],
          patterns: [{ group: ['rehype-*', 'react-markdown/*'], message: 'Render markdown with @/components/shared/SafeMarkdown.' }],
        },
      ],
    },
  },
  {
    // The one place markdown is rendered
    files: ['src/components/shared/SafeMarkdown.jsx'],
    rules: { 'no-restricted-imports': 'off' },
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
