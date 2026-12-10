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
