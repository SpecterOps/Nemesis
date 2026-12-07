import fs from 'node:fs';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The dev container mounts the repo's version.json (tools/generate-version.sh) at /version.json; serve it as the
// prod image's nginx does (never cached, 404 when absent) instead of copying it into public/. Prod builds get the
// file from the Dockerfile's VERSION_JSON build arg.
const VERSION_FILE = process.env.NEMESIS_VERSION_FILE || '/version.json';

function versionJson() {
  return {
    name: 'nemesis-version-json',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use('/version.json', (req, res) => {
        fs.readFile(VERSION_FILE, (err, data) => {
          res.setHeader('Cache-Control', 'no-store');
          if (err) {
            res.statusCode = 404;
            res.end();
            return;
          }
          res.setHeader('Content-Type', 'application/json');
          res.end(data);
        });
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), versionJson()],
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
