# Base image is Node 22, included in the project's CI test matrix.

FROM node:22-alpine

# Apply Alpine security updates
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client
WORKDIR /app

# husky's `prepare` hook runs during `npm install` and exits non-zero when
# there is no .git directory — which .dockerignore deliberately excludes.
ENV HUSKY=0

COPY . .

# Project directories that are not tracked in git but that the app expects to
# exist: media/ for uploads, public/ for static files, themes/ and extensions/
# for add-ons, config/ for node-config.
RUN mkdir -p config themes extensions public media

# compile: TypeScript src -> dist via swc (what `build` and `start` execute).
# build:   webpack bundles for the storefront and admin.
# Match npm version used by successful isolated CI
RUN npm install --global npm@11.19.1 --no-audit --no-fund
RUN node --version && npm --version && test -s package-lock.json

RUN npm ci --include=dev --no-audit --no-fund \
  && npm run compile \
  && npm run compile:db \
  && npm run build

# The server listens on $PORT, defaulting to 3000 (bin/lib/normalizePort.js).
# The previous EXPOSE 80 matched neither the default nor docker-compose.yml.
EXPOSE 3000

# Remove build-time npm tooling from the runtime filesystem
RUN rm -rf /usr/local/lib/node_modules/npm \
    /usr/local/bin/npm /usr/local/bin/npx \
    && test ! -e /usr/local/lib/node_modules/npm \
    && test -f /app/packages/evershop/dist/bin/start/index.js

CMD ["node", "./packages/evershop/dist/bin/start/index.js"]
