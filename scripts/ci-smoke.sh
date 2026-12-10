#!/bin/sh
# Container smoke test, run by CI against `docker compose up --wait` with
# .github/ci/compose.smoke.yml (ports published on 127.0.0.1). Upstreams are
# dummies (*.invalid): this proves the image, auth, healthchecks and process
# hygiene, not Pangolin/TrueNAS connectivity.
# Usage: sh scripts/ci-smoke.sh   (reads tokens from ./.env)
set -eu

env_value() { sed -n "s/^$1=//p" .env; }
AUDIT_TOKEN=$(env_value AUDIT_TOKEN)
TRUENAS_AUDIT_TOKEN=$(env_value TRUENAS_AUDIT_TOKEN)
PANGOLIN=http://127.0.0.1:8001/mcp
TRUENAS=http://127.0.0.1:8000/mcp
IMAGE=ghcr.io/vhschlenker/argus:latest
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"ci","version":"0"}}}'

fail() { echo "FAIL: $1" >&2; exit 1; }
ok() { echo "ok: $1"; }

# status URL [TOKEN] [BODY] -> HTTP status; response body in /tmp/ci-smoke.out
status() {
  url=$1
  token=${2:-}
  body=${3:-$INIT}
  if [ -n "$token" ]; then
    curl -sS -m 20 -o /tmp/ci-smoke.out -w '%{http_code}' \
      -H "Authorization: Bearer $token" \
      -H "Content-Type: application/json" \
      -H "Accept: application/json, text/event-stream" \
      -d "$body" "$url"
  else
    curl -sS -m 20 -o /tmp/ci-smoke.out -w '%{http_code}' \
      -H "Content-Type: application/json" \
      -H "Accept: application/json, text/event-stream" \
      -d "$body" "$url"
  fi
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
[ "$(status "$TRUENAS" "$TRUENAS_AUDIT_TOKEN")" = "200" ] || fail "truenas-mcp rejected the right token"
ok "401 without / with wrong token, 200 with the right one"

echo "--- process hygiene"
for svc in pangolin-audit truenas-mcp; do
  uid=$(docker compose exec -T "$svc" id -u)
  [ "$uid" != "0" ] || fail "$svc runs as root"
  cmdlines=$(docker compose exec -T "$svc" sh -c 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " "')
  for token in "$AUDIT_TOKEN" "$TRUENAS_AUDIT_TOKEN"; do
    case "$cmdlines" in *"$token"*) fail "a bearer token is visible in $svc's process command lines" ;; esac
  done
  ok "$svc: uid $uid, no token in any process command line"
done

echo "--- pinned versions in the image"
truenas_version=$(docker compose exec -T truenas-mcp node -p 'require("/app/node_modules/@truenas/mcp/package.json").version')
[ "$truenas_version" = "0.1.8" ] || fail "@truenas/mcp is $truenas_version, expected the pinned 0.1.8"
ok "@truenas/mcp $truenas_version"

echo "--- startup refuses weak tokens"
for weak in short-token __GENERATE_WITH_openssl_rand_hex_32__; do
  if out=$(docker run --rm -e PANGOLIN_API_URL=https://pangolin.invalid -e PANGOLIN_API_KEY=x \
    -e AUDIT_TOKEN="$weak" "$IMAGE" 2>&1); then
    fail "pangolin-audit started with AUDIT_TOKEN=$weak"
  fi
  case "$out" in *"refusing to start"*) ;; *) fail "unexpected output for AUDIT_TOKEN=$weak: $out" ;; esac
done
ok "short and placeholder AUDIT_TOKEN refused"

echo "OK: container smoke test passed"
