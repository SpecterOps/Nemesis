# Build stage
FROM node:24.22.3-alpine AS base

RUN apk add --no-cache wget

WORKDIR /app

COPY package.json package-lock.json ./

# Install dependencies
RUN npm ci
# version.json is never part of the bundle: the prod image writes it last from the VERSION_JSON build arg, and the dev
# server serves the mounted file (vite.config.js). Excluding a stray local copy keeps the bundle cached.
COPY --exclude=public/version.json . .

########################
# Development
########################
FROM base AS dev
COPY --from=base /app /app/

EXPOSE 80
CMD ["npm", "run", "dev"]

####################
# Production image
####################
FROM base AS bundle
COPY --from=base /app /app/

# Bundling Monaco with sourcemaps outgrows Node's default ~2 GB heap
ENV NODE_OPTIONS=--max-old-space-size=4096

# A minimal placeholder version.json so the Settings page never requests a missing file; the prod stage replaces it
# with VERSION_JSON when the build passes one
RUN npm run build && \
    printf '{"git":{"sha":"unknown","shaShort":"unknown","branch":"unknown","tag":"","dirty":false,"commitTimestamp":"","commitMessage":"","commitAuthor":""},"build":{"timestamp":"%s","source":"unknown"}}\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > dist/version.json


FROM nginx:1.31.10-alpine AS prod
RUN apk add --no-cache wget

COPY --from=bundle /app/dist /usr/share/nginx/html
# Build and git information (tools/generate-version.sh output), passed by the nemesis CLI, tools/nemesis-ctl.sh, the
# k8s build scripts and CI. Declared in this stage only, so a new timestamp never rebuilds the bundle; when it's empty
# the placeholder stays.
ARG VERSION_JSON=""
RUN if [ -n "$VERSION_JSON" ]; then printf '%s\n' "$VERSION_JSON" > /usr/share/nginx/html/version.json; fi
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 3000

CMD ["nginx", "-g", "daemon off;"]
