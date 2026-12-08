#!/bin/sh
# Smoke test for the pangolin-audit MCP server (run inside the compose
# network or against localhost). Usage: sh scripts/smoke.mcp.sh AUDIT_TOKEN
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

echo "--- initialize"
status=$(post "$initialize_body")
echo "HTTP $status"
cat /tmp/smoke-response.json; echo

echo "--- notifications/initialized"
post "$initialized_body" > /dev/null

echo "--- tools/list"
status=$(post "$tools_body")
echo "HTTP $status"
cat /tmp/smoke-response.json; echo
echo "Expected: 200 responses, and pangolin_list_* tools in the last output."
