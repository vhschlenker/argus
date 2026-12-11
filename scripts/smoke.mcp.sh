#!/bin/sh
# Smoke test for the pangolin-audit MCP server (run inside the compose
# network or against localhost). Usage: sh scripts/smoke.mcp.sh AUDIT_TOKEN [url]
# Exits nonzero if any step does not return the expected status.
set -eu

TOKEN="${1:?usage: smoke.mcp.sh AUDIT_TOKEN [url]}"
URL="${2:-http://localhost:8001/mcp}"

initialize_body='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"0.0.0"}}}'
initialized_body='{"jsonrpc":"2.0","method":"notifications/initialized"}'
tools_body='{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

post() {
  curl -sS -o /tmp/smoke-response.json -w '%{http_code}' \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d "$1" "$URL"
}

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

echo "--- initialize"
status=$(post "$initialize_body")
echo "HTTP $status"
cat /tmp/smoke-response.json; echo
[ "$status" = "200" ] || fail "initialize returned HTTP $status (expected 200)"

echo "--- notifications/initialized"
status=$(post "$initialized_body")
echo "HTTP $status"
# Stateless server: notifications are answered with 202 Accepted.
[ "$status" = "200" ] || [ "$status" = "202" ] ||
  fail "notifications/initialized returned HTTP $status (expected 200 or 202)"

echo "--- tools/list"
status=$(post "$tools_body")
echo "HTTP $status"
cat /tmp/smoke-response.json; echo
[ "$status" = "200" ] || fail "tools/list returned HTTP $status (expected 200)"
grep -q "pangolin_list_sites" /tmp/smoke-response.json ||
  fail "tools/list response does not contain pangolin_list_sites"

echo "OK: server reachable, authenticated, tools exposed."
