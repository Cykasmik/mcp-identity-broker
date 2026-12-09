#!/usr/bin/env bash
# Offline smoke test of the production image, run the way OpenShift runs it:
#   arbitrary UID in group 0, read-only root filesystem, a writable volume only at /var/lib/broker,
#   and no network at all. Fails on any attempt to reach a host the config doesn't name.
# Usage: ./smoke.sh [image]   (default mcp-identity-broker:dev)
set -euo pipefail
cd "$(dirname "$0")"
IMG="${1:-mcp-identity-broker:dev}"
CFG=../../mcp-identity-broker/apps.yaml
ISSUER=https://sso.internal.example.com/realms/main
# Every host the sample config names (plus the issuer) is allowed; anything else is a call-out.
HOSTS=$( (grep -oE 'https?://[A-Za-z0-9.-]+' "$CFG"; grep -oE 'https?://[A-Za-z0-9.-]+' <<<"$ISSUER") | sed -E 's#https?://##' | sort -u | paste -sd, -)
NAME=broker-smoke-$$
SECRETS=$(mktemp -d)   # throwaway key for the sample config's private_key_jwt app
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$SECRETS/broker-oauth.key" 2>/dev/null
chmod 755 "$SECRETS"; chmod 644 "$SECRETS/broker-oauth.key"
docker run -d --name "$NAME" --network none --user 1000770000:0 --read-only \
  --tmpfs /var/lib/broker:mode=0770,uid=0,gid=0 --tmpfs /tmp:mode=1777 \
  -v "$PWD/$CFG:/config/apps.yaml:ro" -v "$PWD:/smoke:ro" -v "$SECRETS:/run/secrets:ro" \
  -e APPS_CONFIG=/config/apps.yaml -e OIDC_ISSUER="$ISSUER" -e OIDC_CLIENT_ID=librechat \
  -e BROKER_VAULT_KEY=smoke-vault-key-NOT-SECRET -e RELAY_ALLOWED_ORIGINS=https://chat.internal.example.com \
  -e ALLOWED_HOSTS="$HOSTS" -e NODE_OPTIONS="--import /smoke/egress-guard.mjs" \
  "$IMG" >/dev/null
trap '[ -n "${KEEP:-}" ] || docker rm -f "$NAME" >/dev/null 2>&1; rm -rf "$SECRETS"' EXIT
for i in $(seq 1 40); do docker logs "$NAME" 2>&1 | grep -q '"event":"started"' && break; sleep 0.5; done
PROBE=$(docker exec "$NAME" node /smoke/probe.mjs)
docker kill -s TERM "$NAME" >/dev/null
CODE=$(docker wait "$NAME")
LOGS=$(docker logs "$NAME" 2>&1)
fail=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
check "starts as an arbitrary UID with a read-only root filesystem" "grep -q '\"event\":\"started\"' <<<\"\$LOGS\""
check "health, readiness, metadata, JWKS and the page agent answer" "grep -q '\"healthz\":\[200' <<<\"\$PROBE\" && grep -q '\"readyz\":\[200' <<<\"\$PROBE\" && grep -q '\"prm\":\[200' <<<\"\$PROBE\" && grep -q '\"jwks\":\[200' <<<\"\$PROBE\" && grep -q '\"agent\":\[200' <<<\"\$PROBE\""
check "MCP without a usable token -> 401 pointing at the metadata" "grep -q '\"mcp\":\[401,true\]' <<<\"\$PROBE\""
check "relay socket from another origin -> refused" "grep -q '\"relayBadOrigin\":\"refused\"' <<<\"\$PROBE\""
check "SIGTERM -> clean shutdown, exit 0" "[ \"$CODE\" = 0 ] && grep -q '\"event\":\"stopped\"' <<<\"\$LOGS\""
check "no attempt to reach any host the config doesn't name" "! grep -q EGRESS-ATTEMPT <<<\"\$LOGS\""
check "no secrets or tokens in the logs" "! grep -qE 'eyJ[A-Za-z0-9_-]{5,}\.|NOT-SECRET' <<<\"\$LOGS\""
[ $fail = 0 ] || { echo "--- probe: $PROBE"; echo "--- logs:"; echo "$LOGS" | tail -30; }
exit $fail
