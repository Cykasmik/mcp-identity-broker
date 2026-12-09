#!/bin/sh
# Usage: ./run-stage3.sh   (defaults: LibreChat v0.8.8-rc4, OPENID_REUSE_TOKENS=true)
set -u
cd "$(dirname "$0")"
export COMPOSE_FILE=docker-compose.yml:docker-compose.stage2.yml:docker-compose.stage3.yml
docker compose up -d 2>&1 | grep -i error
docker compose run --rm tester node t/setup-kc.mjs 2>&1 | tail -1
docker compose restart librechat >/dev/null 2>&1
until docker compose logs --since 60s librechat 2>&1 | grep -q 'Server listening'; do sleep 2; done; sleep 5
docker compose logs --since 60s librechat 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -oE 'LibreChat@v[^ ]+|OpenID Connect configured[^.]*' | sort -u
echo "--- attacks on the broker's caller authentication"
docker compose run --rm tester node t/run4.mjs 2>&1 | grep -E "^(PASS|FAIL)|passed|Error"
echo "--- SSO end to end through LibreChat"
docker compose run --rm tester node t/run3.mjs 2>&1 | grep -E "^(PASS|FAIL|INFO)|passed|Error"
echo "--- broker auth events"
docker compose logs broker 2>&1 | grep -oE '"event":"mcp[^}]*' | sed -E 's/"sub":"[^"]*",//' | sort | uniq -c | sort -rn | head -12
echo "--- librechat MCP errors"
docker compose logs librechat 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -iE '\[MCP|oauth|openid' | grep -iE 'error|warn|fail' | sed -E 's/^.*(error|warn): //; s/\{"userId[^}]*\}//; s/[0-9a-f]{24}/<id>/g' | cut -c1-200 | sort | uniq -c | sort -rn | head -12
docker compose --profile test down >/dev/null 2>&1
echo finished
