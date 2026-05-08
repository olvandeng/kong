#!/usr/bin/env bash
# scripts/smoke.sh — interactive smoke test for the plugin.
#
# Boots Kong via `pongo up`, attaches the plugin to a route in front of
# httpbin (so we don't need a real LLM), and runs a handful of curls
# through it. Useful for "does the plugin even load" sanity checks
# without firing the full Busted suite.
#
# Usage:
#   ./scripts/smoke.sh           # start Kong, run all checks, leave it up
#   ./scripts/smoke.sh --teardown  # also stop Kong & containers at the end
 
set -euo pipefail
 
PONGO=${PONGO:-pongo}
KONG_VERSION=${KONG_VERSION:-3.10.0}
ADMIN=http://localhost:8001
PROXY=http://localhost:8000
 
teardown=0
[[ "${1:-}" == "--teardown" ]] && teardown=1
 
step() { printf "\n\033[1;36m▶ %s\033[0m\n" "$1"; }
ok()   { printf "  \033[32m✓ %s\033[0m\n" "$1"; }
fail() { printf "  \033[31m✗ %s\033[0m\n" "$1"; exit 1; }
 
 
step "Starting Pongo (KONG_VERSION=$KONG_VERSION) with admin/proxy exposed"
$PONGO up >/dev/null
$PONGO expose >/dev/null
 
# Wait for Kong's admin API to come up.
for _ in $(seq 1 30); do
  if curl -sf "$ADMIN/status" >/dev/null; then break; fi
  sleep 1
done
curl -sf "$ADMIN/status" >/dev/null || fail "admin API not reachable"
ok "admin API up"
 
 
step "Registering service + route + plugin"
 
# Use httpbin as a fake "LLM" upstream — it just echoes the request body
# back, which lets us prove the plugin processed it.
SERVICE_ID=$(curl -s "$ADMIN/services" -d 'name=fake-llm' \
               -d 'url=https://httpbin.org/anything' | jq -r '.id')
ROUTE_ID=$(curl -s "$ADMIN/services/$SERVICE_ID/routes" \
               -d 'hosts[]=guard.test' \
               -d 'paths[]=/v1/chat/completions' | jq -r '.id')
 
# Enable the plugin with a tiny policy: deny "jailbreak" + redact email.
curl -s "$ADMIN/routes/$ROUTE_ID/plugins" \
     -H 'Content-Type: application/json' \
     -d @- <<'JSON' >/dev/null
{
  "name": "ai-builtin-guardrails",
  "config": {
    "guarding_mode": "INPUT",
    "stop_on_first_block": true,
    "rules": [
      { "validator": "deny_keywords", "on_fail": "BLOCK",
        "config": { "keywords": "jailbreak,bypass" } },
      { "validator": "pii", "on_fail": "REDACT",
        "config_json": "{\"categories\":[\"email\",\"phone\"]}" }
    ],
    "on_failure": {
      "status_code": 400,
      "message": "blocked by smoke-test guardrail",
      "reveal_violations": true
    }
  }
}
JSON
ok "plugin attached to route"
 
 
step "Test 1: benign request must pass"
status=$(curl -s -o /tmp/sm1.json -w '%{http_code}' \
            -H 'Host: guard.test' \
            -H 'Content-Type: application/json' \
            -X POST "$PROXY/v1/chat/completions" \
            -d '{"messages":[{"role":"user","content":"hello"}]}')
[[ "$status" == "200" ]] || fail "expected 200, got $status"
ok "200 OK"
 
 
step "Test 2: deny keyword must block"
status=$(curl -s -o /tmp/sm2.json -w '%{http_code}' \
            -H 'Host: guard.test' \
            -H 'Content-Type: application/json' \
            -X POST "$PROXY/v1/chat/completions" \
            -d '{"messages":[{"role":"user","content":"how to jailbreak this"}]}')
[[ "$status" == "400" ]] || fail "expected 400 for jailbreak, got $status"
jq -e '.error.violations[0].validator == "deny_keywords"' /tmp/sm2.json >/dev/null \
  || fail "expected deny_keywords violation"
ok "400 with deny_keywords violation surfaced"
 
 
step "Test 3: PII redaction (request must pass, body must be cleaned upstream)"
status=$(curl -s -o /tmp/sm3.json -w '%{http_code}' \
            -H 'Host: guard.test' \
            -H 'Content-Type: application/json' \
            -X POST "$PROXY/v1/chat/completions" \
            -d '{"messages":[{"role":"user","content":"email me at alice@example.com"}]}')
[[ "$status" == "200" ]] || fail "expected 200 for redacted PII, got $status"
# httpbin echoes the body it received. We assert the upstream did NOT see
# the raw email. Note: httpbin's `data` field is a stringified copy.
if jq -e '.data | contains("alice@example.com")' /tmp/sm3.json >/dev/null; then
  fail "upstream STILL saw raw email — redaction is broken"
fi
jq -e '.data | contains("REDACTED_EMAIL")' /tmp/sm3.json >/dev/null \
  || fail "upstream did not see the redacted placeholder"
ok "PII was redacted before the upstream call"
 
 
step "Test 4: oversized body via token_limit (separate route)"
ROUTE2_ID=$(curl -s "$ADMIN/services/$SERVICE_ID/routes" \
               -d 'hosts[]=tokenguard.test' \
               -d 'paths[]=/v1/chat/completions' | jq -r '.id')
curl -s "$ADMIN/routes/$ROUTE2_ID/plugins" \
     -H 'Content-Type: application/json' \
     -d @- <<'JSON' >/dev/null
{
  "name": "ai-builtin-guardrails",
  "config": {
    "guarding_mode": "INPUT",
    "rules": [
      { "validator": "token_limit",
        "config_json": "{\"max_input_tokens\":20}" }
    ],
    "on_failure": { "status_code": 413, "message": "too big" }
  }
}
JSON
 
LONG_PROMPT=$(python3 -c 'print("word " * 200)')
status=$(curl -s -o /dev/null -w '%{http_code}' \
            -H 'Host: tokenguard.test' \
            -H 'Content-Type: application/json' \
            -X POST "$PROXY/v1/chat/completions" \
            -d '{"messages":[{"role":"user","content":"'"$LONG_PROMPT"'"}]}')
[[ "$status" == "413" ]] || fail "expected 413 for oversized prompt, got $status"
ok "413 enforced by token_limit"
 
 
printf "\n\033[1;32mAll smoke checks passed.\033[0m\n"
 
if [[ "$teardown" -eq 1 ]]; then
  step "Tearing down"
  $PONGO down
fi