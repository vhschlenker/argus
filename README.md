# argus

On-demand LLM security audits and config verification for a **Pangolin** instance (VPS) and a **TrueNAS 25.10** server, driven from **Open WebUI**. The LLM backend is an external API (Mistral), so **all secrets are redacted before data leaves the tool layer**, and **read-only is enforced at the source, not trusted to the LLM**.

One language (TypeScript), one Docker image, two tool servers:

```
Open WebUI (Docker on TrueNAS)
├── MCP connection 1 → pangolin-audit   (this repo, Streamable HTTP, Bearer)
│                       │ central secret redaction + GET blocklist
│                       └── GET-only ──► Pangolin Integration API (org key, read-only ops)
├── MCP connection 2 → truenas-mcp      (supergateway → official @truenas/mcp@0.1.8, Bearer)
│                       └── RBAC at source ──► TrueNAS JSON-RPC WSS API (audit-ro user, READONLY_ADMIN)
└── MCP connection 3 → https://docs.pangolin.net/mcp   (public, read-only knowledge source)
```

## Security model

| Layer | Mechanism |
|---|---|
| Pangolin writes | Impossible by construction: the only upstream call is `fetch(..., { method: "GET" })`. There is no code path that can issue a write. |
| Pangolin upstream auth | Organization API key restricted to read-only operations (set in the Pangolin dashboard). |
| Pangolin secret leaks | Two independent layers: (1) a **blocklist** refuses known secret-returning GETs (e.g. `/org/{orgId}/pick-site-defaults` returns `newtSecret`); (2) a **central redaction layer** rewrites secret-indicating keys and high-entropy values to `***REDACTED***` in every response, including upstream error text. |
| TrueNAS writes | Enforced at the source: the `audit-ro` user has the **READONLY_ADMIN** role, which only permits `*.query` / `*.get_instance`. The API key is user-linked and sent over HTTPS only (TrueNAS revokes keys sent over plain HTTP). |
| Tool server access | Both MCP endpoints require a Bearer token (`AUDIT_TOKEN`, `TRUENAS_AUDIT_TOKEN`); pangolin-audit fails closed and refuses to start without one. |
| Network | Neither service publishes ports. They are reachable only from the external Open WebUI docker network. |
| Audit trail | All calls are logged as JSON lines (pangolin-audit: request log; truenas-mcp: supergateway `--logFormat json`) via `docker logs`. |
| Optional hardening | The Pangolin api subdomain is public and Bearer-only — consider a Traefik IP allowlist for your TrueNAS WAN IP. |

## Tools (pangolin-audit)

Paths follow the vendored OpenAPI spec in `specs/pangolin-openapi.json`.

| Tool | Upstream GET |
|---|---|
| `pangolin_list_orgs` | `/orgs` |
| `pangolin_list_sites` | `/org/{orgId}/sites` |
| `pangolin_list_resources` | `/org/{orgId}/resources` |
| `pangolin_list_rules` | `/resource/{resourceId}/rules` |
| `pangolin_list_roles` | `/org/{orgId}/roles` |
| `pangolin_list_users` | `/org/{orgId}/users` |
| `pangolin_list_domains` | `/org/{orgId}/domains` |
| `pangolin_get_access_logs` | `/org/{orgId}/logs/access` |
| `pangolin_read` | any non-blocklisted GET path (generic escape hatch) |

Blocked paths (extend via `PANGOLIN_BLOCKLIST_EXTRA`): `pick-site-defaults`, `pick-client-defaults`, `site-provisioning-keys*`, `api-keys*`, `access-tokens*`, `virtual-api-keys*`.

## Prerequisites

**Pangolin**

1. Integration API enabled (`config/config.yml`: `flags: enable_integration_api: true`, port 3003, Traefik router on an api subdomain) — Swagger at `https://api.<domain>/v1/docs`.
2. Create an **Organization API key** in the dashboard; select only read-only operations. Test:
   ```sh
   curl -H "Authorization: Bearer KEY" https://api.<domain>/v1/orgs
   ```

**TrueNAS**

1. Create user `audit-ro` (Credentials → Local Users), assign the **Read-Only Administrator** role.
2. Create a **user-linked API key** (My API Keys, set an expiry). Note: 25.10's only API is JSON-RPC 2.0 over WebSocket (`wss://<host>/api/current`).
3. For self-signed TLS, grab the SHA-256 fingerprint:
   ```sh
   openssl s_client -connect <host>:443 </dev/null 2>/dev/null \
     | openssl x509 -noout -fingerprint -sha256
   ```

**Open WebUI**

- MCP (Streamable HTTP) support needs 0.6.31+. Admin: Settings → Integrations → External Tool Servers.

## Deploy

```sh
cp .env.example .env       # fill in keys and tokens
docker compose up -d --build   # or: pull ghcr.io/vhschlenker/argus:latest (built by CI)
```

The compose file expects the image on GHCR; `build: ./` is kept as a local fallback. Find the Open WebUI network name and set `OPENWEBUI_NETWORK`:

```sh
docker inspect <openwebui-container> -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}'
# TrueNAS apps usually: ix-<app>_default
```

## Register in Open WebUI

Admin → Settings → Integrations → External Tool Servers → Add Connection, Type **MCP (Streamable HTTP)**, Auth **Bearer**:

| Connection | URL | Key |
|---|---|---|
| Pangolin audit | `http://pangolin-audit:8001/mcp` | `AUDIT_TOKEN` |
| TrueNAS | `http://truenas-mcp:8000/mcp` | `TRUENAS_AUDIT_TOKEN` |
| Pangolin docs | `https://docs.pangolin.net/mcp` | (none) |

## Smoke tests

```sh
# health
docker compose exec pangolin-audit node -e "fetch('http://localhost:8001/healthz').then(r=>r.text()).then(console.log)"
# unauthenticated MCP call must be 401
docker compose exec pangolin-audit node -e "fetch('http://localhost:8001/mcp',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-03-26',capabilities:{},clientInfo:{name:'smoke',version:'0'}}})}).then(r=>console.log(r.status))"
# authenticated initialize + tools/list: run scripts/smoke.mcp.sh AUDIT_TOKEN
sh scripts/smoke.mcp.sh "$(grep AUDIT_TOKEN .env | cut -d= -f2)"
```

Then verify redaction in the first real audit: responses must show `***REDACTED***` where secrets would appear.

## Audit prompt (example)

> You are auditing my homelab perimeter and storage. Using the pangolin-audit tools, enumerate orgs, sites, resources, rules, roles and users, and check for: publicly exposed resources without auth, overly permissive rules, admin-role creep, disabled resources still routed, and unusual entries in the access log. Then use the TrueNAS tools to report pool health, disk state, services, and any users or shares that look risky. Do not attempt any change; this is read-only. Summarize findings with severity ratings.

## Development

```sh
npm ci
npm test          # vitest: redaction, blocklist, path validation
npm run typecheck
npm run build
```

- `specs/pangolin-openapi.json` is the vendored Pangolin Integration API spec (fetched from `/v1/openapi.json`); regenerate when Pangolin changes.
- `@truenas/mcp` is pinned at `0.1.8` (0.x alpha): upgrade deliberately, review its changelog first.
- The redaction layer is heuristic (key-name regex + entropy value check). Spot-check after the first audit; add misses to `src/redaction.ts` and `src/blocklist.ts`.

## Caveats

- `@truenas/mcp` is early alpha; keep it pinned. Mutating tools are plan/confirm + elicitation gated upstream; through Open WebUI, elicitation forwarding is unverified — if mutating tools are refused, that is intended (RBAC blocks writes anyway).
- TrueNAS responses pass through the official MCP without an additional redaction layer (RBAC limits them to `*.query`/`*.get_instance`); treat its output accordingly when auditing.
- `npx -y @truenas/mcp` configuration (e.g. TLS fingerprint pinning) is passed through environment variables; check `npx -y @truenas/mcp --help` on first deploy.
