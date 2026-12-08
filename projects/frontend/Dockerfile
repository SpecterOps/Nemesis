########################
# Dependencies and source (shared by dev and bundle)
########################
FROM node:24.22.3-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS base
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci
# version.json is never part of the bundle: the prod image writes it last from the VERSION_JSON build arg, and the dev
# server serves the mounted file (vite.config.js). Excluding a stray local copy keeps the bundle cached.
COPY --exclude=public/version.json . .

########################
# Development
########################
FROM base AS dev
EXPOSE 80
CMD ["npm", "run", "dev"]

########################
# Bundle
########################
FROM base AS bundle
# Bundling Monaco with sourcemaps outgrows Node's default ~2 GB heap
ENV NODE_OPTIONS=--max-old-space-size=4096
# A minimal placeholder version.json so the Settings page never requests a missing file; the prod stage replaces it
# with VERSION_JSON when the build passes one
RUN npm run build && \
    printf '{"git":{"sha":"unknown","shaShort":"unknown","branch":"unknown","tag":"","dirty":false,"commitTimestamp":"","commitMessage":"","commitAuthor":""},"build":{"timestamp":"%s","source":"unknown"}}\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > dist/version.json

########################
# Production: static files from nginx, run as its nginx user (busybox wget serves the health check)
########################
FROM nginx:1.31.10-alpine-slim@sha256:c293b28729906d97fa5302fce3bd79bd27a3ea9a5d9604e21c6ff0ebf14549fc AS prod
RUN sed -i -e '/^user /d' -e 's#^pid .*#pid /tmp/nginx.pid;#' /etc/nginx/nginx.conf && \
    chown -R nginx:nginx /var/cache/nginx
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=bundle /app/dist /usr/share/nginx/html
# Build and git information (tools/generate-version.sh output), passed by the nemesis CLI, tools/nemesis-ctl.sh, the
# k8s build scripts and CI. Declared in this stage only, so a new timestamp never rebuilds the bundle; when it's empty
# the placeholder stays.
ARG VERSION_JSON=""
RUN if [ -n "$VERSION_JSON" ]; then printf '%s\n' "$VERSION_JSON" > /usr/share/nginx/html/version.json; fi
USER nginx

EXPOSE 3000

CMD ["nginx", "-g", "daemon off;"]
