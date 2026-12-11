# syntax=docker/dockerfile:1

# Alpine (musl): ~30% smaller than node:26-slim with fewer OS packages to
# patch; all production dependencies are pure JS. Pinned by multi-arch index
# digest; Dependabot proposes updates.
FROM node:26-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

# Node 24 binary, used ONLY to run the truenas-mcp process: @truenas/mcp
# (<= 0.1.12, undici 7) refuses certificate pinning under Node 26, whose
# built-in undici 8 wraps the global dispatcher. Same Alpine base as below.
# Drop this stage once upstream supports Node 26 or pinning isn't needed.
FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS node24

FROM node:26-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e
# Runtime hardening (Trivy, CI smoke job):
# - Alpine security fixes newer than the base image's last rebuild are
#   applied here instead of waiting for the next node image.
# - npm, npx and corepack are removed: both services run `node` directly
#   (no npx since the pinned .bin launch), and npm's bundled dependencies
#   (e.g. node-tar) were the bulk of the image's HIGH CVEs.
RUN apk upgrade --no-cache \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
     /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=node24 /usr/local/bin/node /usr/local/bin/node24
USER node
# Probes /healthz on PORT (default 8001, the pangolin-audit server). The
# truenas-mcp compose service overrides this for supergateway on port 8000.
# No curl in the image (busybox wget only), so use Node's built-in fetch.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||8001)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
# Default: the pangolin-audit MCP server. The truenas-mcp compose service
# overrides the command to run supergateway + @truenas/mcp from the same image.
CMD ["node", "dist/index.js"]
