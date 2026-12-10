# syntax=docker/dockerfile:1

# Base image pinned by multi-arch index digest; Dependabot proposes updates.
FROM node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818
# Runtime hardening (Trivy, CI smoke job):
# - Debian security fixes newer than the base image's last rebuild are
#   applied here instead of waiting for the next node image.
# - npm, npx and corepack are removed: both services run `node` directly
#   (no npx since the pinned .bin launch), and npm's bundled dependencies
#   (e.g. node-tar) were the bulk of the image's HIGH CVEs.
RUN apt-get update \
  && apt-get -y upgrade --no-install-recommends \
  && rm -rf /var/lib/apt/lists/* \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
     /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
USER node
# Probes /healthz on PORT (default 8001, the pangolin-audit server). The
# truenas-mcp compose service overrides this for supergateway on port 8000.
# No curl/wget in the slim image, so use Node's built-in fetch.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||8001)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
# Default: the pangolin-audit MCP server. The truenas-mcp compose service
# overrides the command to run supergateway + @truenas/mcp from the same image.
CMD ["node", "dist/index.js"]
