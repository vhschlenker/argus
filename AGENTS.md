# AGENTS.md

Working notes for coding agents. Read before changing anything.

## Commands

- `npm test` (must pass before any commit), `npm run typecheck`, `npm run build`.
- `npm run gen:allowlist` — regenerate `src/allowlist.generated.ts` after updating `specs/pangolin-openapi.json`; review the diff.
- `sh scripts/smoke.mcp.sh TOKEN [url]` — MCP handshake against a running pangolin-audit.
- `sh scripts/ci-smoke.sh` — container smoke test (CI `smoke` job; needs Docker).
- `node scripts/check-github-settings.mjs` — read-only check of the GitHub repo settings; the user runs it with a fine-grained read-only token (`GITHUB_TOKEN`).

## Commit conventions (user requirement)

- One-line commit messages, no body, no trailers.
- Agents never push and never offer to. Commit locally, the user pushes.
- Commits landing via merged PRs (e.g. Dependabot) may be multi-line.

## Architecture decisions (don't relitigate without asking)

- TypeScript end-to-end, least self-written code. TrueNAS side: official `@truenas/mcp` (pinned exactly, 0.x alpha — upgrade deliberately) behind supergateway; the only first-party code there is `src/truenas-config.ts`, which generates truenas-mcp's config file.
- One image (`ghcr.io/vhschlenker/argus`, `node:26-alpine`, pinned by digest), two containers. Don't merge them (failure isolation). Node 26 baseline, with one exception: the truenas-mcp process runs on a Node 24 binary (`node24` stage) because `@truenas/mcp` (≤ 0.1.12, undici 7) refuses certificate pinning under Node 26's undici 8. Remove the exception once upstream fixes it or the NAS has a CA-signed cert (then no pin is needed).
- Pangolin client is hand-written and GET-only (`src/pangolin.ts`); never add other methods. The vendored spec is the source of truth; paths are relative to `/v1` (`API_PREFIX`).
- Defense in depth for Pangolin: spec-generated allowlist AND blocklist AND redaction. Anything that lets a secret reach a tool response is a security bug.
- TrueNAS: `audit-ro` user with READONLY_ADMIN (broad read access: treat its key as sensitive), plus `readOnly: true` and a reviewed tool allowlist in the generated config.
- supergateway runs `--stateful` (one truenas-mcp process and NAS login per MCP session; Open WebUI opens one session per chat turn).
- Every tool stays read-only. Tool output contains attacker-influenceable text (logs, names, headers), so never add a tool that writes or calls caller-chosen hosts.

## Deployment

Runs on TrueNAS 25.10 as a Custom App (Apps UI variant in the README): env files on a dataset, shared network `argus-owui`, Pangolin Enterprise, NAS reached at its LAN IP on port 8443 with a pinned self-signed certificate.

## Gotchas

**Runtime**
- Launch MCPs via `/app/node_modules/.bin/…`, never `npx -y` (could fetch an unpinned version).
- `@truenas/mcp` reads only its JSON config file (`TRUENAS_MCP_CONFIG`), never `TRUENAS_URL`/`TRUENAS_API_KEY` directly. Its docs are in `node_modules/@truenas/mcp/README.md`; tool definitions in `@truenas/mcp-base`.
- supergateway's key comes from `SUPERGATEWAY_API_KEY` (env, not argv — argv is visible in `ps`). Unset means no auth; the compose `:?` guard prevents that.
- Both containers refuse weak tokens at startup: pangolin-audit checks `AUDIT_TOKEN`, `dist/truenas-config.js` checks `SUPERGATEWAY_API_KEY` (unset would mean an unauthenticated gateway).
- TrueNAS's default cert is self-signed: without `TRUENAS_TLS_FINGERPRINT` connections are refused. `allowSelfSigned` is deliberately not exposed. The pin breaks whenever the NAS cert is renewed: update the fingerprint then. CI runs with a pin, so the Node-26 pinning bug can't come back unnoticed.
- Express 5 passes `app.listen` errors to the callback; `src/index.ts` must keep exiting on them.
- Launch logic lives in the image, not in compose: `bin/truenas-gateway` (config generation + supergateway flags) and one `HEALTHCHECK` (`dist/healthcheck.js`, probes `PORT` or 8001/8000) for both containers. Keep the compose files and the Custom App template free of commands, entrypoints and healthchecks so users never have to edit them when the launch changes.

**Redaction, blocklist, allowlist**
- Redaction is heuristic: over-redacting is fine, under-redacting is not. Add a test for every gap. Identifier keys (`id`, `*Id`, `name`, `alias`, domains) skip the value heuristics so the model can reuse IDs — don't widen that to keys that could hold secrets.
- Not blocklisted, covered only by redaction — spot-check these first: `/org/{orgId}/idp` (clientSecret, JSON in `apiConfig`), `/invitations`, `/logs/request` (captured headers), `/alert-rule/{id}` (webhooks), `/event-streaming-destination` (export targets, auth headers), `/ai-providers`; TrueNAS `app_config`.
- Share links (`/access-tokens`) are deliberately not blocklisted (metadata + one-way `tokenHash`); the `accessTokens` key is exempt from whole-value redaction only as an array (`RECORD_LIST_KEY`), so the hash and ID inside are still redacted. API keys stay blocked.
- Blocklist matching lowercases and collapses `//` (Pangolin's router is case-insensitive); `%` is rejected. `PANGOLIN_BLOCKLIST_EXTRA` patterns must be lowercase.
- After regenerating the allowlist, read each new endpoint's spec description, not just its path (that's how `/virtual-api-key/{id}`, which returns a decrypted secret, was found).

**Tools**
- Public resources (`/resource/{id}`) and private resources (`/private-resource/{siteResourceId}`, "site resources") are separate endpoints with separate ID spaces; `pangolin_list_resources` returns public ones only. The same split applies to logs (request log = public, connection log = private). Tool descriptions must point the model to the right family, or it guesses IDs on the wrong endpoint. Lists are paginated (20 per page by default); the `paging` description tells the model to check `pagination.total`.
- Adding a Pangolin tool: one `server.tool` call in `src/tools.ts` plus one `TOOL_PATHS` entry in `test/tools.test.ts` (drives tool-set, path and spec-parameter checks); multi-call tools (`pangolin_get_private_resource_access`) get their own test. Param names mirror the spec. Parameters argus handles itself instead of sending upstream (e.g. `groupBy`, `top`) go in `LOCAL_PARAMS`, or the spec-parameter check fails.
- `serverInstructions` (`src/tools.ts`) is sent as MCP instructions, which Open WebUI appends to the system prompt. It names `audit-ro` (`DEFAULT_USERNAME`, deliberately not configurable: pangolin-audit can't see the TrueNAS side) and the Pangolin docs tools: update it if either changes (the test only checks `pangolin_*` names).
- TrueNAS tools: `TRUENAS_TOOLS` (offered) vs `EXCLUDED_TOOLS` (with reasons: raw-text secret risk, or not audit-relevant). After an `@truenas/mcp` upgrade the test fails until every new tool is placed in one list — judge from the tool's description. Tool definitions cost model context (~45k tokens for the current list).

**CI and GitHub**
- Pin actions to full SHAs of releases ≥14 days old; Dependabot has matching cooldowns. New actions must match the allowed patterns in repo settings or the job fails with "not allowed".
- Workflow rules (enforced by zizmor + actionlint): `persist-credentials: false`, no `${{ }}` inside `run:` (use `env:`), no package-manager cache. Run both locally before changing workflows.
- `smoke` job runs the rendered Custom App template (not `docker-compose.yml`) and checks health, auth, path guards, stateful sessions, served TrueNAS tool set, no tokens in process args, no npm in the image; then Trivy. Publishing only after it passes.
- GitHub MCP server is configured read-only (runs, job logs, alerts): use it instead of asking for pasted logs; use `hide_secret: true` for secret scanning; never read its config (holds the PAT). It cannot read repo settings.
- A Dependabot PR opened before a fix on main fails for the old reason: read the job log, ask the user for `@dependabot rebase`.
- "Cancelled" runs on main after quick successive pushes are concurrency queueing; check the newest run.

**Deployment**
- Pangolin API key: grant only the read operations in the README table's Required column, and keep that column in sync when adding a tool ("Export Logs" is read-only despite the name). Never grant the operations behind blocked endpoints. Org keys can't call `/orgs` (root keys only), so tools use `PANGOLIN_ORG_ID`; IdP endpoints need an Enterprise license or a root key.
- The user runs Pangolin Enterprise (licensed). License-gated: the log tools (access/action/SSH), resource policies, resource sessions, IdP, DNS blocking. If those return 403 while others work, suspect the license. The open-source build lacks these routes entirely.
- Re-compare the box's `/v1/openapi.json` with the vendored spec after every Pangolin upgrade.
- Network: argus and Open WebUI share a dedicated external network (`argus-owui`, created via `docker network create`, joined from the Open WebUI app's Network → Networks field). Never attach to an app's `ix-internal-<app>-*-net`: it's app-owned (created/removed on start/stop), despite the name not a Docker `internal` network.
- One layout, two files: `deploy/truenas-custom-app.yml.example` (Apps UI, placeholder paths) and `docker-compose.yml` (same plus `build`, env files next to it). Neither holds secrets, only `env_file` paths to `pangolin.env`/`truenas.env` (one per container, root-only); `deploy/*.env.example` are the only env templates. Change both files together: CI fails if they differ beyond `build`/`env_file`, and checks the per-container env split. TrueNAS stores the YAML verbatim and validates it with `docker compose config`; Stop+Start recreates the containers (re-reads env files).

**Dev machine**
- No Docker, no `gh`. To run `ci-smoke.sh` locally, start `dist/index.js` and `bin/truenas-gateway` (with `/app/` mapped to the repo) directly and put a small `docker` shim on PATH; it reads the tokens from `pangolin.env`/`truenas.env` in `ARGUS_ENV_DIR` (default `.`) (npm-absence and `/proc` checks are only meaningful in CI).
- Clone upstream sources for verification into the session scratchpad, never the working tree; never execute them.
- After trimming tests, mutation-check: break one safety property at a time and confirm a test fails.
- `npm ci` warns that esbuild's install script is blocked (npm 11); harmless.
