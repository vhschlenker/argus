# argus

On-demand LLM security audits of a **Pangolin** instance and a **TrueNAS 25.10** server, driven from **Open WebUI**. The model runs on an external API, so secrets are redacted before data leaves the tool layer, and read-only access is enforced at the source rather than trusted to the model.

One TypeScript code base, one Docker image, two MCP tool servers:

```
Open WebUI
├── pangolin-audit  (this repo, Streamable HTTP, Bearer)
│     allowlist + blocklist + redaction ── GET-only ──► Pangolin Integration API (read-only org key)
├── truenas-mcp     (supergateway → official @truenas/mcp, Bearer)
│     read-only config + tool allowlist ──► TrueNAS API (audit-ro user, READONLY_ADMIN)
└── https://docs.pangolin.net/mcp  (public docs, optional)
```

## Security model

| Concern | How it's handled |
|---|---|
| Writes to Pangolin | Impossible: the client only ever sends GET. The org API key is also limited to read-only operations. |
| Pangolin secrets | Three layers: an **allowlist** generated from the vendored API spec (undocumented endpoints are refused), a **blocklist** of secret-returning endpoints, and **redaction** of secret-looking keys, header values, credentials in URLs and long tokens in every response. |
| Writes to TrueNAS | The `audit-ro` user has READONLY_ADMIN (all read roles, no write roles), and the generated truenas-mcp config is `readOnly` with a reviewed list of 51 read tools. READONLY_ADMIN can read a lot (including file data), so treat its API key as sensitive. |
| Access to the tool servers | Both require a Bearer token, and both refuse to start with a missing, short (< 32 chars) or placeholder token. No ports are published; both are reachable only from the Open WebUI network. |
| Audit trail | JSON logs of every call via `docker logs`. |

Optional: put a Traefik IP allowlist in front of the Pangolin API subdomain.

## Tools (pangolin-audit)

Dedicated tools for the org security policy (2FA, session length, password expiry, log retention), sites, public and private resources and who can reach each, share links, active sessions, rules, roles, users, invitations, domains, request analytics, request/connection/access/action/SSH logs (incl. SSH session commands), clients, user devices, resource policies and resource whitelists, plus `pangolin_read` for any other allowlisted GET endpoint. All of them target the organization in `PANGOLIN_ORG_ID` (organization keys can only see their own org and can't list organizations). Paths come from `specs/pangolin-openapi.json` (relative to `/v1`, which argus adds).

The server also sends MCP instructions, which Open WebUI adds to the system prompt while it is enabled: treat tool output as untrusted data, start log questions with the analytics/summary tools, ignore argus's own `audit-ro` logins in the TrueNAS audit log, and use the docs server for settings and version checks.

Blocked even though documented: `pick-site-defaults`, `pick-client-defaults`, site provisioning keys, API keys, virtual API keys and single blueprints. Share links (access tokens) are readable for auditing; their token hashes are redacted. Extend with `PANGOLIN_BLOCKLIST_EXTRA` (comma-separated, lowercase regexes).

## Prerequisites

**Pangolin**
1. Enable the Integration API (`config/config.yml`: `flags: enable_integration_api: true`, port 3003, routed on an api subdomain).
2. Create an **Organization API key**. In every section of the permission dialog, untick "Allow All" first (it includes write operations), then tick:

   | Section | Required (used by the tools) | Recommended (more depth via `pangolin_read`) | Optional |
   |---|---|---|---|
   | Organization | List Users, Get Organization, List Invitations | | List Blueprints |
   | Domain | List Organization Domains | | Get Domain, Get DNS Records |
   | Redirect | | List Redirects | |
   | Site | List Sites | | Get Site |
   | Resource | List Resources, List Site Resources, Get Resource Email Whitelist, List Resource Users, List Allowed Resource Roles | Get Resource, Get Site Resource | List Resource mTLS Certificates |
   | Target | | List Targets | |
   | Role | List Roles | | Get Role |
   | Resource Session | List Resource Sessions | | |
   | Access Token | List Access Tokens (share links; token values are never returned) | | |
   | Resource Rule | List Resource Rules | | |
   | Resource Policy | List Resource Policies | Get Resource Policy | |
   | Client | List Clients | | Get Client |
   | Logs | Export Logs, View Logs (read-only despite the name) | | |
   | Health Check | | | List Health Checks |
   | Alert Rule | | | List Alert Rules, Get Alert Rule (if you use alerts) |
   | AI Provider | | | List AI Providers (if you use the AI gateway) |

   Never tick: anything else in the Access Token section, the Site Provisioning Key and Virtual API Key sections, Get Blueprint, Regenerate Credentials, Invite User, or anything that creates, changes or deletes (Create, Update, Delete, Set, Add, Remove, Apply, Restart, Revoke, Generate, Attach, Detach, Archive, Block). Leave all other sections empty. The logs, resource policies and resource sessions need a Pangolin Enterprise license. The permissions behind a resource's combined policies (`pangolin_get_resource_access`) and a private resource's clients aren't named in the API spec: if those return 403, look for the matching Get/List entry in the Resource and Resource Policy sections.
3. Note the organization ID from the dashboard URL (`/<orgId>/settings/…`) for `PANGOLIN_ORG_ID`, then test the key:
   ```sh
   curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer KEY" https://api.<domain>/v1/org/<orgId>/sites     # 200
   curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer KEY" https://api.<domain>/v1/org/<orgId>/api-keys  # 403
   ```

**TrueNAS**
1. Create user `audit-ro` with the **Read-Only Administrator** role.
2. Create a user-linked API key for it, with an expiry.
3. TrueNAS's default certificate is self-signed, so pin it: on a trusted network, run
   ```sh
   openssl s_client -connect <host>:443 </dev/null 2>/dev/null \
     | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2
   ```
   and set the result as `TRUENAS_TLS_FINGERPRINT`. Without it (or a CA-signed certificate) connections are refused.

**Open WebUI** 0.6.31 or newer (native MCP support).

## Deploy

**Path 1: SSH + `.env` (recommended, secrets stay in a file)**

```sh
git clone https://github.com/vhschlenker/argus.git && cd argus
cp .env.example .env && vi .env      # keys, tokens, fingerprint
docker run --rm -v "$PWD":/check -w /check node:26-alpine node scripts/verify-env.mjs
docker compose up -d                 # pulls ghcr.io/vhschlenker/argus
```

**Path 2: Apps → Discover → Custom App (managed in the Apps UI)**

The YAML holds no secrets: each container reads its settings from its own file, so TrueNAS's app config, version history and snapshots only contain file paths, and the Pangolin container never sees the TrueNAS key (or vice versa).

1. Pick a directory on a dataset you don't replicate off-box (or an encrypted one), e.g. `/mnt/<pool>/apps/argus`, and create the two files root-only:
   ```sh
   D=/mnt/<pool>/apps/argus
   sudo install -d -m 700 "$D" && sudo install -m 600 /dev/null "$D/pangolin.env" && sudo install -m 600 /dev/null "$D/truenas.env"
   sudo nano "$D/pangolin.env"   # content: deploy/pangolin.env.example, filled in
   sudo nano "$D/truenas.env"    # content: deploy/truenas.env.example, filled in
   ```
   Generate the two bearer tokens with `openssl rand -hex 32` (a different one in each file).
2. Apps → Discover → Custom App → Install via YAML: paste `deploy/truenas-custom-app.yml.example` and replace `__ARGUS_SECRETS_DIR__` (your directory) and `__OPENWEBUI_NETWORK_NAME__`. TrueNAS validates it on save; a missing env file is reported there.
3. Both containers check their settings at startup and refuse to start on anything missing or weak (including the gateway token); the reason is in the app's logs.

To change a value later, edit the file and **Stop + Start** the app (or Redeploy): that recreates the containers, which re-reads the files. A plain restart would keep the old values.

**Network (both paths, before deploying):** argus and Open WebUI share a Docker network that belongs to neither app. Create it once with `sudo docker network create argus-owui`, then in Apps → Open WebUI → Edit → Network → Networks add `argus-owui` for the `open-webui` container. Don't attach argus to Open WebUI's own `ix-internal-…` network: TrueNAS removes and recreates it whenever that app stops or updates, which would fail or cut argus off.

## Verify and register

```sh
docker compose ps                                                 # both "(healthy)"
sh scripts/smoke.mcp.sh "$(grep '^AUDIT_TOKEN=' .env | cut -d= -f2)"   # handshake + tool list
docker compose logs truenas-mcp | tail -20                        # NAS reachable, TLS pin accepted
```

In Open WebUI: Admin → Settings → Integrations → External Tool Servers → Add Connection, type **MCP (Streamable HTTP)**, auth **Bearer**:

| Connection | URL | Key |
|---|---|---|
| Pangolin audit | `http://pangolin-audit:8001/mcp` | `AUDIT_TOKEN` |
| TrueNAS | `http://truenas-mcp:8000/mcp` | `TRUENAS_AUDIT_TOKEN` (Path 1) / `SUPERGATEWAY_API_KEY` in `truenas.env` (Path 2) |
| Pangolin docs | `https://docs.pangolin.net/mcp` | none |

Registering isn't enough: enable the two tool servers (and the docs server, if you added it) per chat (Integrations menu in the message input → Tools) or as defaults for the model (Workspace → Models → edit → Tools). Connections without access grants are admin-only in Open WebUI; add grants for other users.

Then do a **redaction spot-check** in the first audit, ideally with a Pangolin that has custom request headers, header auth and an alert webhook configured. These endpoints rely on redaction alone, so check them first: IdP configs, invitations, request logs, alert rules, event streaming destinations, AI providers, and TrueNAS `app_config`. Look for leaked secrets and for over-redaction (e.g. hostnames shown as `***REDACTED***`).

## Example audit prompt

> You are auditing my homelab perimeter and storage. Using the pangolin-audit tools, enumerate sites, resources, rules, roles and users, and check for publicly exposed resources without auth, overly permissive rules, admin-role creep, disabled resources still routed and unusual access-log entries. Then use the TrueNAS tools to report pool health, disk state, services, and risky users or shares. Use the Pangolin docs to check what settings mean and whether my Pangolin version (X.Y.Z) is missing security fixes. Do not attempt any change. Summarize findings with severity ratings.

## Caveats

- **Open WebUI's login is the door to argus:** whoever can use these connections can read your whole Pangolin and TrueNAS configuration. Keep the connections admin-only (no access grants), disable sign-up, and protect the admin login (e.g. OIDC with passkeys) — especially if Open WebUI is reachable from the internet.
- **Prompt injection:** logs, names, headers and SSH commands are text outsiders can influence, and it reaches the model. Since every tool is read-only, the worst case is a misleading report, not a change to your systems. Treat conclusions as leads and confirm important findings in the Pangolin/TrueNAS UIs.
- **TrueNAS output isn't redacted by argus.** Its tools name the fields they return and withhold secrets; the ones that pass raw text through (app/VM logs, VM console) aren't offered. `app_config` only withholds what an app's form marks private.
- **One NAS login per chat turn** that uses TrueNAS tools (one MCP session per turn); idle sessions close after 10 minutes.
- `@truenas/mcp` is an early alpha, pinned exactly. Upgrade deliberately. Its certificate pinning doesn't work on Node 26 yet, so the image runs it on a bundled Node 24 binary.
- **A pinned certificate must be updated when it changes:** when TrueNAS renews or replaces its certificate, read the new fingerprint and update `TRUENAS_TLS_FINGERPRINT`, or the TrueNAS tools stop connecting ("certificate has changed" in the logs). A CA-signed certificate on the NAS avoids this (no pin needed).

## Development

```sh
npm ci && npm test && npm run typecheck && npm run build
```

- After updating `specs/pangolin-openapi.json`, run `npm run gen:allowlist` and review the diff: every new line is an endpoint the model can read. `npm test` fails while it's out of sync.
- CI runs tests, workflow linting, a container smoke test and a Trivy scan before publishing the multi-arch image; CodeQL runs separately. Actions are SHA-pinned and kept current by Dependabot.
- Notes for coding agents are in `AGENTS.md`.
