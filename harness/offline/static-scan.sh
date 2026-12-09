#!/usr/bin/env bash
# Disconnected networks: the code the broker ships (server, page agent, extension) must not name any
# outside host. Example hosts in comments and docs are allowed (example.com, localhost).
set -euo pipefail
cd "$(dirname "$0")/../../mcp-identity-broker"
hits=$(grep -rnoE "https?://[A-Za-z0-9.-]+" src frontend extension \
  | grep -vE "example\.(com|org)|localhost|127\.0\.0\.1|//x(\b|$)|http://proxy\b" || true)
if [ -n "$hits" ]; then echo "FAIL external hosts in shipped code:"; echo "$hits"; exit 1; fi
echo "PASS shipped code names no outside host"
