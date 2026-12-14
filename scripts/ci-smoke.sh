#!/bin/sh
# Container smoke test, run by CI against `docker compose up --wait` of the
# rendered Custom App template with .github/ci/compose.smoke.yml (ports
# published on 127.0.0.1; COMPOSE_FILE names both). Upstreams are dummies
# (*.invalid): this proves the image, auth, healthchecks and process
# hygiene, not Pangolin/TrueNAS connectivity.
# Usage: sh scripts/ci-smoke.sh   (reads tokens from pangolin.env and
# truenas.env in $ARGUS_ENV_DIR, default .)
set -eu

env_value() { sed -n "s/^$2=//p" "${ARGUS_ENV_DIR:-.}/$1"; }
AUDIT_TOKEN=$(env_value pangolin.env AUDIT_TOKEN)
GATEWAY_TOKEN=$(env_value truenas.env SUPERGATEWAY_API_KEY)
[ -n "$AUDIT_TOKEN" ] && [ -n "$GATEWAY_TOKEN" ] || { echo "FAIL: tokens not found in the env files" >&2; exit 1; }
PANGOLIN=http://127.0.0.1:8001/mcp
TRUENAS=http://127.0.0.1:8000/mcp
IMAGE=ghcr.io/vhschlenker/argus:latest
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"ci","version":"0"}}}'

fail() { echo "FAIL: $1" >&2; exit 1; }
ok() { echo "ok: $1"; }

# status URL [TOKEN] [BODY] -> HTTP status; response body in /tmp/ci-smoke.out,
# headers in /tmp/ci-smoke.hdr. Sends Mcp-Session-Id when SESSION_ID is set.
SESSION_ID=
status() {
  url=$1
  token=${2:-}
  body=${3:-$INIT}
  set -- -sS -m 20 -o /tmp/ci-smoke.out -D /tmp/ci-smoke.hdr -w '%{http_code}' \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream"
  if [ -n "$token" ]; then set -- "$@" -H "Authorization: Bearer $token"; fi
  if [ -n "$SESSION_ID" ]; then set -- "$@" -H "Mcp-Session-Id: $SESSION_ID"; fi
  curl "$@" -d "$body" "$url"
}

# Mcp-Session-Id of the last response (header names are case-insensitive).
session_header() {
  tr -d '\r' < /tmp/ci-smoke.hdr | awk -F': ' 'tolower($1) == "mcp-session-id" { print $2 }'
}

tool_call() {
  printf '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"pangolin_read","arguments":{"path":"%s"}}}' "$1"
}

echo "--- health (compose --wait already required healthy)"
for svc in pangolin-audit truenas-mcp; do
  health=$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q "$svc")")
  [ "$health" = "healthy" ] || fail "$svc health is '$health'"
  ok "$svc healthy"
done

echo "--- pangolin-audit auth"
[ "$(status "$PANGOLIN")" = "401" ] || fail "pangolin-audit accepted a request without token"
[ "$(status "$PANGOLIN" wrong-token)" = "401" ] || fail "pangolin-audit accepted a wrong token"
ok "401 without / with wrong token"
sh scripts/smoke.mcp.sh "$AUDIT_TOKEN" "$PANGOLIN" >/dev/null || fail "MCP handshake (smoke.mcp.sh)"
ok "initialize + tools/list"

echo "--- pangolin-audit path guards (refused before any upstream request)"
[ "$(status "$PANGOLIN" "$AUDIT_TOKEN" "$(tool_call /org/x/API-KEYS)")" = "200" ] || fail "tools/call HTTP"
grep -q "is blocked" /tmp/ci-smoke.out || fail "blocklist did not refuse /org/x/API-KEYS: $(cat /tmp/ci-smoke.out)"
ok "blocklist refuses /org/x/API-KEYS"
[ "$(status "$PANGOLIN" "$AUDIT_TOKEN" "$(tool_call /org/x/not-a-real-endpoint)")" = "200" ] || fail "tools/call HTTP"
grep -q "not a documented" /tmp/ci-smoke.out || fail "allowlist did not refuse an undocumented path: $(cat /tmp/ci-smoke.out)"
ok "allowlist refuses undocumented paths"

echo "--- truenas-mcp (supergateway) auth via SUPERGATEWAY_API_KEY"
[ "$(status "$TRUENAS")" = "401" ] || fail "truenas-mcp accepted a request without token"
[ "$(status "$TRUENAS" wrong-token)" = "401" ] || fail "truenas-mcp accepted a wrong token"
[ "$(status "$TRUENAS" "$GATEWAY_TOKEN")" = "200" ] || fail "truenas-mcp rejected the right token"
ok "401 without / with wrong token, 200 with the right one"

echo "--- truenas-mcp: stateful session serving the generated read-only config"
# The child runs against a dummy host (*.invalid): it starts, serves no
# system, and still answers initialize and tools/list. supergateway frames
# replies as SSE (data: lines). With --stateful, initialize opens a session
# (one child for its lifetime) and every later request must carry its id.
mcp_json() { sed -n 's/^data: //p' /tmp/ci-smoke.out; }
[ "$(status "$TRUENAS" "$GATEWAY_TOKEN")" = "200" ] || fail "truenas-mcp initialize HTTP"
mcp_json | grep -q '"name":"truenas-mcp"' || fail "truenas-mcp did not answer initialize: $(cat /tmp/ci-smoke.out)"
SESSION_ID=$(session_header)
[ -n "$SESSION_ID" ] || fail "initialize returned no Mcp-Session-Id: is supergateway running with --stateful?"
ok "initialize answered by truenas-mcp in session ${SESSION_ID%%-*}… (config file found and accepted)"
code=$(status "$TRUENAS" "$GATEWAY_TOKEN" '{"jsonrpc":"2.0","method":"notifications/initialized"}')
[ "$code" = "202" ] || [ "$code" = "200" ] || fail "notifications/initialized returned HTTP $code"
[ "$(status "$TRUENAS" "$GATEWAY_TOKEN" '{"jsonrpc":"2.0","id":2,"method":"tools/list"}')" = "200" ] ||
  fail "truenas-mcp tools/list HTTP (in session)"
tools=$(mcp_json | node -e '
  const m = JSON.parse(require("fs").readFileSync(0, "utf8"));
  console.log(m.result.tools.map((t) => t.name).sort().join(" "));')
# Expected set straight from the image's compiled allowlist, so this check
# cannot drift from TRUENAS_TOOLS.
expected=$(docker compose exec -T truenas-mcp node --input-type=module -e '
  const m = await import("/app/dist/truenas-config.js");
  console.log([...m.TRUENAS_TOOLS].sort().join(" "));')
[ -n "$expected" ] || fail "could not read TRUENAS_TOOLS from the image"
[ "$tools" = "$expected" ] || fail "truenas-mcp serves a different tool set than TRUENAS_TOOLS: served [$tools] expected [$expected]"
for denied in app_logs vm_logs vm_console_read ups_config snapshots_create vm_stop service_control; do
  case " $tools " in *" $denied "*) fail "truenas-mcp offers $denied" ;; esac
done
ok "exactly the $(echo "$tools" | wc -w | tr -d ' ') allowlisted read-only tools; no log/console, excluded or mutating tools"
session=$SESSION_ID; SESSION_ID=
[ "$(status "$TRUENAS" "$GATEWAY_TOKEN" '{"jsonrpc":"2.0","id":3,"method":"tools/list"}')" = "400" ] ||
  fail "a request without Mcp-Session-Id was not refused: stateful mode is off"
code=$(curl -sS -m 20 -o /dev/null -w '%{http_code}' -X DELETE \
  -H "Authorization: Bearer $GATEWAY_TOKEN" -H "Mcp-Session-Id: $session" "$TRUENAS")
[ "$code" = "200" ] || fail "DELETE of the session returned HTTP $code"
SESSION_ID=$session
[ "$(status "$TRUENAS" "$GATEWAY_TOKEN" '{"jsonrpc":"2.0","id":4,"method":"tools/list"}')" = "404" ] ||
  fail "the deleted session still answers"
SESSION_ID=
ok "stateful: no session id -> 400, DELETE ends the session, deleted session -> 404"
# bin/truenas-gateway sets TRUENAS_MCP_CONFIG for its own process only, so
# the container env may not have it: fall back to the launcher's default.
cfg_check=$(docker compose exec -T truenas-mcp node -p '
  const fs = require("fs"), p = process.env.TRUENAS_MCP_CONFIG || "/tmp/truenas-mcp/config.json";
  [(fs.statSync(p).mode & 0o777).toString(8), fs.readFileSync(p, "utf8").includes(process.env.TRUENAS_API_KEY)].join(" ")') ||
  fail "could not read the generated truenas-mcp config file in the container"
[ "$cfg_check" = "600 false" ] || fail "config file mode/contents check returned '$cfg_check' (want '600 false')"
ok "config file is 0600 and holds no API key"

echo "--- process hygiene"
for svc in pangolin-audit truenas-mcp; do
  uid=$(docker compose exec -T "$svc" id -u)
  [ "$uid" != "0" ] || fail "$svc runs as root"
  cmdlines=$(docker compose exec -T "$svc" sh -c 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " "')
  for token in "$AUDIT_TOKEN" "$GATEWAY_TOKEN"; do
    case "$cmdlines" in *"$token"*) fail "a bearer token is visible in $svc's process command lines" ;; esac
  done
  ok "$svc: uid $uid, no token in any process command line"
done

echo "--- runtime image has no package managers"
# Removed in the Dockerfile: unused at runtime, and npm's bundled
# dependencies carried most of the image's CVEs.
found=$(docker compose exec -T pangolin-audit sh -c 'for b in npm npx corepack yarn; do command -v "$b"; done; ls -d /usr/local/lib/node_modules/npm 2>/dev/null; true')
[ -z "$found" ] || fail "package manager present in the runtime image: $found"
ok "no npm/npx/corepack/yarn"

echo "--- pinned versions in the image"
truenas_version=$(docker compose exec -T truenas-mcp node -p 'require("/app/node_modules/@truenas/mcp/package.json").version')
[ "$truenas_version" = "0.1.8" ] || fail "@truenas/mcp is $truenas_version, expected the pinned 0.1.8"
ok "@truenas/mcp $truenas_version"
node24=$(docker compose exec -T truenas-mcp /usr/local/bin/node24 -v)
case "$node24" in v24.*) ;; *) fail "truenas-mcp's Node binary is '$node24', expected v24.x" ;; esac
ok "truenas-mcp runs on Node $node24 (pinning-compatible)"

echo "--- startup refuses weak tokens"
for weak in short-token __GENERATE_WITH_openssl_rand_hex_32__; do
  if out=$(docker run --rm -e PANGOLIN_API_URL=https://pangolin.invalid -e PANGOLIN_API_KEY=x -e PANGOLIN_ORG_ID=ci-org \
    -e AUDIT_TOKEN="$weak" "$IMAGE" 2>&1); then
    fail "pangolin-audit started with AUDIT_TOKEN=$weak"
  fi
  case "$out" in *"refusing to start"*) ;; *) fail "unexpected output for AUDIT_TOKEN=$weak: $out" ;; esac
done
ok "short and placeholder AUDIT_TOKEN refused"
for weak in "" short-token __GENERATE_WITH_openssl_rand_hex_32__; do
  if out=$(docker run --rm -e TRUENAS_URL=https://truenas.invalid -e TRUENAS_API_KEY=x \
    -e SUPERGATEWAY_API_KEY="$weak" "$IMAGE" node dist/truenas-config.js 2>&1); then
    fail "truenas-mcp config step accepted SUPERGATEWAY_API_KEY='$weak'"
  fi
  case "$out" in *"refusing to start"*) ;; *) fail "unexpected output for SUPERGATEWAY_API_KEY='$weak': $out" ;; esac
done
ok "missing, short and placeholder SUPERGATEWAY_API_KEY refused (gateway never runs unauthenticated)"

echo "OK: container smoke test passed"
