#!/bin/sh
# Stage 6: agents, MCP authorization, per-request approval (browser + CIBA), device flow, gateways,
# proxy chains, two-tier PKI with CRL/OCSP, SPIFFE rotation, KMS-held keys. Needs ./gen-certs.sh.
# Usage: ./run-stage6.sh        KEEP=1 leaves the stack up afterwards.
set -u
cd "$(dirname "$0")"
export COMPOSE_FILE=docker-compose.yml:docker-compose.stage4.yml:docker-compose.stage5.yml:docker-compose.stage6.yml
mkdir -p out/svid && rm -f out/vault6.json out/vault6.json.dek
cp certs/broker-svid-1.chain.crt out/svid/svid.pem && cp certs/broker-svid-1.key out/svid/svid.key
docker compose --profile test down -v >/dev/null 2>&1
docker compose --profile test build -q 2>&1 | grep -iE "error|failed" || true
docker compose up -d vault 2>&1 | grep -iE "error" || true
docker compose run --rm tester node t/vault-init.mjs 2>&1 | tail -1
docker compose up -d 2>&1 | grep -iE "error" || true
docker compose run --rm tester node t/setup-kc.mjs 2>&1 | tail -1
docker compose run --rm tester node t/setup-kc6.mjs 2>&1 | tail -1
echo "--- unit checks"
docker compose run --rm -e BROKER_VAULT_KMS= -v "$PWD/test:/t:ro" --entrypoint node broker /t/unit.mjs 2>&1 | tail -1
echo "--- stage 6"
docker compose run --rm tester node t/run7.mjs
code=$?
echo "--- broker events"
docker compose logs broker 2>&1 | grep -oE '"event":"[a-z-]+' | sort | uniq -c | sort -rn
[ "${KEEP:-0}" = 1 ] || docker compose --profile test down -v >/dev/null 2>&1
exit $code
