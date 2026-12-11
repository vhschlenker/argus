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
| Pangolin secret leaks | Three independent layers: (1) an **allowlist** generated from the vendored spec admits only documented GET endpoints, so endpoints added by a newer Pangolin are refused until reviewed; (2) a **blocklist** refuses known secret-returning GETs (e.g. `/org/{orgId}/pick-site-defaults` returns `newtSecret`); (3) a **central redaction layer** rewrites secret-indicating keys, header values in `{name, value}` lists, auth-scheme credentials (`Bearer …`, `Basic …`), URL userinfo and secret query parameters, and high-entropy tokens to `***REDACTED***` in every response — including inside JSON-encoded string fields and upstream error text. |
| TrueNAS writes | Enforced at the source: the `audit-ro` user has the **READONLY_ADMIN** role, which in 25.10 is the union of all `*_READ` roles and no `*_WRITE` role. That is read-only but broad (it includes reading file data, API key and session listings), so treat the API key as a sensitive credential. The API key is user-linked and sent over HTTPS only (TrueNAS revokes keys sent over plain HTTP). Additionally the generated truenas-mcp config sets `readOnly` and offers only a reviewed list of 51 audit-relevant read tools (no app/VM logs or consoles: raw text that could carry credentials). |
| Tool server access | Both MCP endpoints require a Bearer token (`AUDIT_TOKEN`, `TRUENAS_AUDIT_TOKEN`); pangolin-audit fails closed and refuses to start without one, or with a token shorter than 32 characters or still set to an example `__PLACEHOLDER__`. supergateway cannot enforce that, so `verify-env.mjs` checks both tokens on the `.env` path; on the Custom App path, replacing the placeholder is manual. The TrueNAS gateway gets its token via `SUPERGATEWAY_API_KEY` (environment), never the command line, so it does not show up in `ps` on the host. |
| Network | Neither service publishes ports. They are reachable only from the external Open WebUI docker network. |
| Audit trail | All calls are logged as JSON lines (pangolin-audit: request log; truenas-mcp: supergateway `--logFormat json`) via `docker logs`. |
| Optional hardening | The Pangolin api subdomain is public and Bearer-only — consider a Traefik IP allowlist for your TrueNAS WAN IP. On the TrueNAS side the generated truenas-mcp config already offers only the reviewed tool list (`TRUENAS_TOOLS` in `src/truenas-config.ts`); RBAC remains the real enforcement. |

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
| `pangolin_get_action_logs` | `/org/{orgId}/logs/action` |
| `pangolin_get_ssh_sessions` | `/org/{orgId}/logs/ssh` |
| `pangolin_get_ssh_session_commands` | `/org/{orgId}/logs/ssh/{sshSessionLogId}/commands` |
| `pangolin_list_clients` | `/org/{orgId}/clients` |
| `pangolin_list_user_devices` | `/org/{orgId}/user-devices` |
| `pangolin_list_resource_policies` | `/org/{orgId}/resource-policies` |
| `pangolin_get_resource_whitelist` | `/resource/{resourceId}/whitelist` |
| `pangolin_read` | any allowlisted, non-blocklisted GET path (generic escape hatch) |

Allowed paths: the GET endpoints of `specs/pangolin-openapi.json` minus the blocklist, the spec/root endpoints and non-JSON endpoints (CSV log exports), generated into `src/allowlist.generated.ts` (paths are relative to the API's `/v1` mount point, which argus adds itself).

Blocked paths (extend via `PANGOLIN_BLOCKLIST_EXTRA`): `pick-site-defaults`, `pick-client-defaults`, `site-provisioning-keys*`, `api-keys*`, `access-tokens*`, `virtual-api-keys*`, `virtual-api-key/{id}` (returns the decrypted secret), `blueprint` (single blueprint contents as YAML, which can carry resource auth; the `/org/{orgId}/blueprints` run list stays allowed). Paths are lowercased and repeated slashes collapsed before matching (Pangolin routes case-insensitively), and `%` is rejected outright, so extra patterns must be lowercase. An invalid extra regex stops the server at startup.

## Prerequisites

**Pangolin**

1. Integration API enabled (`config/config.yml`: `flags: enable_integration_api: true`, port 3003, Traefik router on an api subdomain) — Swagger at `https://api.<domain>/v1/docs`.
2. Create an **Organization API key** in the dashboard; select only read-only operations. Test:
   ```sh
   curl -H "Authorization: Bearer KEY" https://api.<domain>/v1/orgs
   ```

**TrueNAS**

1. Create user `audit-ro` (Credentials → Local Users), assign the **Read-Only Administrator** role.
2. Create a **user-linked API key** (My API Keys, set an expiry). Note: 25.10's only API is JSON-RPC 2.0 over WebSocket; `@truenas/mcp` discovers the version via `/api/versions` and connects to `wss://<host>/api/v25.10.x`.
3. For self-signed TLS (TrueNAS's default certificate), grab the SHA-256 fingerprint on a trusted network and set it as `TRUENAS_TLS_FINGERPRINT`; without it the connection is refused:
   ```sh
   openssl s_client -connect <host>:443 </dev/null 2>/dev/null \
     | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2
   ```
   `@truenas/mcp` is configured by a JSON file; the truenas-mcp container generates it at start from `TRUENAS_URL`, `TRUENAS_USERNAME` (default `audit-ro`), `TRUENAS_TLS_FINGERPRINT` and `TRUENAS_API_KEY` (referenced by name, so the file holds no key).

**Open WebUI**

- MCP (Streamable HTTP) support needs 0.6.31+. Admin: Settings → Integrations → External Tool Servers.

## Deploy

Two supported paths on TrueNAS 25.10 (both end up with the same containers on the Open WebUI network):

**Path 1 — SSH + `.env` (recommended: secrets stay in a file)**

```sh
ssh admin@<truenas>
git clone https://github.com/vhschlenker/argus.git && cd argus   # or rsync the folder from your workstation
cp .env.example .env && vi .env        # fill in keys, tokens, network name
docker run --rm -v "$PWD":/check -w /check node:26-alpine node scripts/verify-env.mjs   # TrueNAS has no host Node
docker network ls | grep openwebui     # confirm OPENWEBUI_NETWORK (see note below)
docker compose up -d --build           # or pull ghcr.io/vhschlenker/argus once CI has built it
```

**Path 2 — Apps UI → Discover → Custom App → Install via YAML**

Use `deploy/truenas-custom-app.yml.example`: replace every `__PLACEHOLDER__`, paste it into the YAML editor, install. Caveats of the UI path (verified against TrueNAS docs and community threads):

- The UI does **not** interpolate `${VAR}` — values must be inline, which is why the example file has no variables.
- `build:` is not usable there; the image must come from GHCR (first push to GitHub must have completed so CI built and published it).
- Secrets entered in the UI are stored in the TrueNAS app configuration, not a file.

**Network name note:** TrueNAS app networks are named `ix-<app>_default` on some versions and `ix-<app>-default` on newer ones. Do not guess — run `docker network ls | grep openwebui` (or `docker inspect <openwebui-container>`) and set `OPENWEBUI_NETWORK` accordingly. If the name differs, argus and Open WebUI will silently not see each other (`bad signal`/name resolution errors from Open WebUI are the symptom).

### Post-deploy verification on the TrueNAS box

```sh
# 1. Both containers up and healthy (STATUS must show "(healthy)")
docker compose ps
docker compose exec pangolin-audit node -e "fetch('http://localhost:8001/healthz').then(r=>r.text()).then(console.log)"
docker compose exec truenas-mcp node -e "fetch('http://localhost:8000/healthz').then(r=>r.status).then(console.log)"

# 2. Name resolution from the Open WebUI network (expect 200, not DNS errors)
docker run --rm --network "$OPENWEBUI_NETWORK" curlimages/curl -sS http://pangolin-audit:8001/healthz
docker run --rm --network "$OPENWEBUI_NETWORK" curlimages/curl -sS http://truenas-mcp:8000/healthz

# 3. MCP handshake with auth (expect a JSON-RPC result, not 401)
sh scripts/smoke.mcp.sh "$(grep ^AUDIT_TOKEN .env | cut -d= -f2)"

# 4. @truenas/mcp reaches the NAS itself (check its TLS options if this fails)
docker compose logs truenas-mcp | tail -20

# 5. Spot-check redaction: call pangolin_list_sites in Open WebUI and search
#    the response for ***REDACTED***; it must appear where secrets would be.
#    The test Pangolin should have at least one resource with custom request
#    headers, header auth and an alert webhook, or the header/webhook rules
#    go untested.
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
sh scripts/smoke.mcp.sh "$(grep '^AUDIT_TOKEN=' .env | cut -d= -f2)"
```

truenas-mcp runs stateful: an authenticated `initialize` answers with an `Mcp-Session-Id` header, and every later request must send it (without it: HTTP 400). `scripts/ci-smoke.sh` shows the full exchange, including `DELETE` to end the session.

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

CI (`.github/workflows/ci.yml`) runs tests, typecheck, `npm audit` and `npm audit signatures`; lints the workflows with zizmor and actionlint; builds the image and smoke-tests it with docker compose (`scripts/ci-smoke.sh`); scans it with Trivy; and only then builds and pushes the multi-arch image. CodeQL runs separately. All actions are pinned by commit SHA and kept current by Dependabot.

- `specs/pangolin-openapi.json` is the vendored Pangolin Integration API spec (fetched from `/v1/openapi.json`); regenerate when Pangolin changes, then run `npm run gen:allowlist` and **review the diff of `src/allowlist.generated.ts`**: every added line is a new endpoint the LLM can read. Block secret-bearing ones in `src/blocklist.ts` (the generator drops blocked paths). `npm test` fails while the generated file is out of sync with the spec.
- `@truenas/mcp` is pinned at `0.1.8` (0.x alpha): upgrade deliberately, review its changelog first.
- The redaction layer is heuristic (key-name regex, name/value header pairs, JSON-in-string parsing, free-text token scan). It over-redacts on purpose: long mixed alphanumeric tokens (16+ chars, letters and digits) are replaced even inside otherwise harmless strings. Identifier fields (`id`, `*Id`, `name`, `*Name`, `alias`, `subdomain`, `fullDomain`, `baseDomain`) are exempt from these value checks so the model can use user-chosen identifiers like `warehouse-west-2` in follow-up calls; key-name rules still apply to them. Spot-check after the first audit; add misses to `src/redaction.ts` and `src/blocklist.ts` with a test. Some secret-adjacent endpoints are intentionally not blocked and rely on redaction: `/org/{orgId}/idp` (clientSecret, also inside the JSON-encoded `apiConfig`), `/org/{orgId}/invitations`, `/org/{orgId}/logs/request` (captured request headers), `/org/{orgId}/alert-rule/{id}` (webhook URLs and headers), `/org/{orgId}/ai-providers` and `/ai-provider/{id}` (undocumented response schema, likely upstream provider API keys) — check these first.

## Caveats

- **Indirect prompt injection:** tool results carry text outsiders can influence (access and request logs incl. paths and headers, resource and app names, SSH commands). A crafted entry can try to steer the model, e.g. to downplay findings. Every tool is read-only, so the worst case is a misleading audit report, not a change to your systems; treat the model's conclusions as leads and confirm important findings in the Pangolin/TrueNAS UIs.
- `@truenas/mcp` is early alpha; keep it pinned. Mutating tools are plan/confirm + elicitation gated upstream; through Open WebUI, elicitation forwarding is unverified — if mutating tools are refused, that is intended (RBAC blocks writes anyway).
- TrueNAS responses pass through the official MCP without an additional redaction layer (RBAC limits the key to read roles).
- supergateway runs stateful: each MCP session (Open WebUI opens one per chat turn and closes it afterwards) gets its own `@truenas/mcp` process, which logs in to the NAS once. Expect one login per chat turn that uses TrueNAS tools in the TrueNAS audit log. Sessions idle for 10 minutes are closed. Its tools name the fields they return and say which secrets they withhold; the three that pass raw text through (app/VM logs, VM console) are not offered. `app_config` withholds only values an app's form marks private, so include it in the spot-check.
