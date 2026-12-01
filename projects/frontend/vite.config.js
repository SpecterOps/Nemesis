import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  // Never load .env files: runtime settings come from env.js (env.sh at container start), and a stray .env here
  // must not end up in the bundle. import.meta.env.DEV/PROD/MODE are built in and still work.
  envDir: false,
  // base: '/dashboard/', // if using the /dashboard route
  server: {
    port: 3000,
    host: true, // Needed for Docker
  },
  build: {
    outDir: 'dist',
    sourcemap: true,
  },
  resolve: {
    alias: {
      '@': '/src',
    },
  },
});