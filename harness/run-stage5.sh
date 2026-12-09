#!/bin/sh
# Stage 5: every sign-in method end to end (SIMULATED Ping OAuth 2.1, token exchange, passwords, multi-step web apps).
# Usage: ./run-stage5.sh        Needs ./gen-certs.sh to have been run.
set -u
cd "$(dirname "$0")"
export COMPOSE_FILE=docker-compose.yml:docker-compose.stage4.yml:docker-compose.stage5.yml
mkdir -p out && rm -f out/vault.json
docker compose --profile test down -v >/dev/null 2>&1   # start clean: no grants left from an earlier run
docker compose --profile test build -q 2>&1 | grep -iE "error|failed" || true
docker compose up -d 2>&1 | grep -iE "error" || true
docker compose run --rm tester node t/setup-kc.mjs 2>&1 | tail -1
echo "--- unit checks"
docker compose run --rm -v "$PWD/test:/t:ro" --entrypoint node broker /t/unit.mjs 2>&1 | tail -1
echo "--- build the browser extension from apps.stage5.yaml"
rm -rf out/ext
docker compose run --rm --entrypoint node broker extension/build.mjs --apps /config/apps.stage5.yaml --librechat https://page.lab.test --out /out/ext
echo "--- stage 5"
docker compose run --rm tester node t/run6.mjs
code=$?
echo "--- broker events"
docker compose logs broker 2>&1 | grep -oE '"event":"[a-z-]+' | sort | uniq -c | sort -rn
[ "${KEEP:-0}" = 1 ] || docker compose --profile test down -v >/dev/null 2>&1
exit $code
