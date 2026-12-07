import tseslint from 'typescript-eslint';

import baseConfig from './eslint.config.js';

// The base config plus rules that need type information, run on pre-push and in CI: a typed run takes
// ~17 s, too slow for the per-commit hook. Run with `npm run lint:types`.
export default [
  ...baseConfig,
  {
    files: ['src/**/*.{js,jsx}'],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: {
        ecmaFeatures: { jsx: true },
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: { '@typescript-eslint': tseslint.plugin },
    rules: {
      // A promise nobody awaits, catches or marks `void`: its rejection is unhandled and the UI fails silently
      // (node:test reports a failing test or suite itself: the promises test() and describe() return never reject)
      '@typescript-eslint/no-floating-promises': [
        'error',
        {
          allowForKnownSafeCalls: [
            { from: 'package', package: 'node:test', name: ['test', 'it', 'describe', 'suite'] },
          ],
        },
      ],
      // An async function where a void callback is expected (onClick, setTimeout): the caller drops its rejection
      '@typescript-eslint/no-misused-promises': 'error',
      // An object stringified by default shows "[object Object]" to the user instead of its content
      '@typescript-eslint/no-base-to-string': 'error',
      // A template literal interpolating an object, null or undefined renders "[object Object]" or "undefined"
      '@typescript-eslint/restrict-template-expressions': 'error',
    },
  },
];
