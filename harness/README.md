# Test harness

A self-contained lab on one Docker network. Paid or internal systems are **simulated**; open-source pieces are real.

| Service | Real or simulated | Role |
|---|---|---|
| `broker` | Real (this repo) | The identity broker, built from `../mcp-identity-broker` |
| `librechat`, `mongo` | Real | LibreChat (stage 2 and 3) |
| `keycloak` | Real | OIDC provider; people sign in with their client certificate (stage 3) |
| `edge` | Real (nginx) | TLS front door for `chat.lab.test` and `broker.lab.test` |
| `confluence` | Simulated | Confluence Data Center REST: PAT auth, CQL search, per-space permissions |
| `pkiapps` | Simulated | Cert-gated apps behind mutual TLS, one per host: records, claims, Content Manager-style, no-CORS, partial-CORS, SAML, OIDC, Windows-login, session-cookie, HTML-only |
| `simllm` | Simulated | OpenAI-compatible model that deterministically calls the MCP tools |
| `tester` | Real | Node + Playwright + Chromium; each test user gets their own certificate store |

Test users are `alice` and `bob`. Alice can see the HR space and restricted records; Bob can't.

## Setup

```bash
./gen-certs.sh   # simulated CA, server certs, and alice/bob client certs (.p12 password: test)
```

## Stages

| Stage | Run | Proves |
|---|---|---|
| **3: SSO (current)** | `./run-stage3.sh` | Certificate login to Keycloak, LibreChat over OIDC, the broker verifying each person's token, search and fetch as each person, Content Manager, and 7 attacks on caller authentication |
| 2: LibreChat UI | `COMPOSE_FILE=docker-compose.yml:docker-compose.stage2.yml docker compose run --rm tester node t/run2.mjs` | The chat UI driving the broker with email login |
| 1: direct MCP | `docker compose run --rm tester` | Broker behaviour over raw MCP |

`run-stage3.sh` defaults to LibreChat `v0.8.8-rc4` with `OPENID_REUSE_TOKENS=true`. Override with `LIBRECHAT_TAG=...`. On `v0.8.7`, tool calls fail because LibreChat doesn't forward the token.

> Stages 1 and 2 predate the broker's token authentication: they identify users by `X-User-Id` or by email login, which the secured broker now rejects. They're kept for reference; stage 3 is the current suite.

## App compatibility checks

`appcheck-targets.txt` lists the simulated apps. With `pkiapps` up, run [`appcheck`](../appcheck) against them:

```bash
docker compose up -d pkiapps
docker run --rm --network mcp-broker-test_lab -v "$PWD/../appcheck:/a:ro" -v "$PWD/certs:/certs:ro" \
  -v "$PWD/appcheck-targets.txt:/t.txt:ro" registry.access.redhat.com/ubi9/ubi \
  bash -c 'echo test | /a/appcheck.sh --origin https://chat.lab.test --file /t.txt --cert /certs/alice.p12 --pass --cacert /certs/ca.crt'
```

## Clean up

```bash
COMPOSE_FILE=docker-compose.yml:docker-compose.stage2.yml:docker-compose.stage3.yml docker compose --profile test down
```
