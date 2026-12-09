# Test harness

A self-contained lab on one Docker network. Paid or internal systems are **simulated**; open-source pieces are real.

| Service | Real or simulated | Role |
|---|---|---|
| `broker` | Real (this repo) | The identity broker, built from `../mcp-identity-broker` |
| `librechat`, `mongo` | Real | LibreChat (stage 2 and 3) |
| `keycloak` | Real | OIDC provider; people sign in with their client certificate (stage 3) |
| `edge` | Real (nginx) | TLS front door for `chat.lab.test`, `broker.lab.test` and (stage 4) the https page origin `page.lab.test` |
| `confluence` | Simulated | Confluence Data Center REST: PAT auth, CQL search, `/rest/api/search` with excerpts, per-space permissions. Also answers as `jira.internal.test`: a Jira-style API with JQL and the same PATs |
| `pkiapps` | Simulated | Legacy apps, one per host. Behind mutual TLS: records, claims, Content Manager-style, no-CORS, partial-CORS, SAML, OIDC, Negotiate, session-cookie, HTML-only, SOAP, PDF, paged, rate-limited, slow, oversized, IE mode, SignalR, SiteMinder, needs-the-Ops-cert, HTML portal; and (stage 5) SharePoint-style form digest, ASP.NET WebForms viewstate, an XSRF-cookie app and an app with its own TOTP sign-in page. Plus an IIS-style cert-on-`/secure` server (`:8444`), an optional-cert server (`:8445`) and a plain-http app (`:8080`) |
| `ping` | Simulated PingFederate, built on the open-source, OpenID-certified `oidc-provider` | A strict OAuth 2.1 server (stage 6 adds actor tokens with per-agent scope policy, CIBA with a simulated phone, device code, a public client, and `tls_client_auth` by SPIFFE ID) with Ping's endpoint paths: PAR required, DPoP with server nonces, `private_key_jwt`, `tls_client_auth` with certificate-bound tokens, PKCE, RFC 8707 resources with JWT access tokens, refresh-token rotation, revocation, token exchange (trusting Keycloak) and an Entra-style on-behalf-of grant. Sign-in pages: account picker, password, TOTP, passkeys (WebAuthn). Also serves the resource APIs (`api.internal.test`, which check DPoP proofs, certificate binding and `acr`, and step up with `insufficient_user_authentication`) and a single-page app (`spa.internal.test`) that keeps its token in sessionStorage (stage 5) |
| `legacy`, `proxied`, `proxy` | Simulated | A 2012-era OAuth 2.0 server (stage 6: `plain` PKCE only, form-encoded answers, errors with HTTP 200, 15 s tokens, password grant, identity only from `/api/user`) and password-era apps: Basic, Digest (MD5, `qop=auth`, nonces go stale after 20 s), Java form login (CSRF field, session dies after 3 requests), API-key login (session token lasts 2 requests); an app only reachable from a DMZ network, through a forward proxy that wants `Proxy-Authorization` (stage 5) |
| `kerberos` | Real (MIT Kerberos, Apache `mod_auth_gssapi`) | A KDC for realm `LAB.TEST` standing in for Active Directory, and an intranet app protected by SPNEGO (stage 4) |
| `shim` | Simulated | The https page that loads the real `relay-agent.js`, standing in for LibreChat in stage 4 |
| `simllm` | Simulated | OpenAI-compatible model that deterministically calls the MCP tools |
| `vault` | Real (HashiCorp Vault, dev mode) | KMS for stage 6: Transit keys for the vault's envelope encryption and the broker's ES256 signing key, AppRole login |
| `pki` | Real (OpenSSL) | Two-tier PKI services for stage 6: an OCSP responder and the CRL distribution point for the root and issuing CA |
| `gateway`, `gwbackend` | Simulated | Stage 6 gateways on one TLS port, by SNI: a PingAccess-style gateway (validates Ping tokens, strips identity headers the client sent, injects its own signed identity JWT) and a TLS-terminating proxy (requires the person's certificate, checks chain and OCSP, forwards it in a header); plus an app whose server certificate is revoked |
| `proxy-a`, `proxy-b`, `chained` | Simulated | Two authenticating forward proxies in a row, in front of an app only the second can reach (stage 6) |
| `tester` | Real | Node + Playwright + Chromium; each test user gets their own certificate store |

Test users are `alice` and `bob`, and in stage 6 `carol` and `dave`, whose certificates come from the issuing CA (dave's is revoked). Alice can see the HR space and restricted records; Bob can't. Alice also has a second certificate (`OU=Ops`) for the app that needs it, a Kerberos principal, a TOTP seed and (created during the test) a passkey on a virtual authenticator. All passwords, keys and seeds are fake lab values.

## Setup

```bash
./gen-certs.sh   # simulated CA, server certs, alice/bob client certs (.p12 password: test),
                 # the broker's own client cert and its private_key_jwt signing key; a root +
                 # issuing CA with CRLs and an OCSP signer, carol/dave certs, two SPIFFE SVIDs
```

## Stages

| Stage | Run | Proves |
|---|---|---|
| **6: agents, MCP authorization, PKI, JWKS** | `./run-stage6.sh` | 57 unit checks, then 48 live checks: RFC 9728 metadata and audience/scope checks on the broker; agents proven by key (claimed names ignored, wrong keys refused); actor tokens naming the agent and the person-plus-agent intersection; per-agent allowlists; `insufficient_scope` re-exchange and the incremental-scope link; public client with PKCE + DPoP; device code; CIBA to a phone; per-request approval in the tab and on the phone; a PingAccess-style gateway ignoring a forged identity header; a revoked server certificate (CRL); the worst OAuth server and the password grant; two proxies in a row; SPIFFE SVID rotation without restart; a TLS-terminating gateway with chain + OCSP (good and revoked certificates); Keycloak key rotation to ES256; KMS (Vault Transit) envelope encryption and signing-key rotation with pre-publication in the broker's JWKS. `KEEP=1` leaves the stack up |
| **5: every sign-in method** | `./run-stage5.sh` | 57 unit checks, then 53 live checks from the best to the worst: token exchange and on-behalf-of with no prompt; OAuth 2.1 at the simulated Ping through the agent's Connect button (PAR, DPoP, `private_key_jwt`); someone else's sign-in link refused; classic OAuth with no discovery, account picker and 20 s tokens that refresh and rotate; `tls_client_auth` with certificate-bound tokens and TOTP; step-up to a passkey; Basic, Digest, form login, API-key login and a proxied app, with sessions renewed; SharePoint digest, WebForms viewstate; through the extension an XSRF cookie, an MFA page the person finishes in the tab shown, and a single-page app's own token; revoking consent revokes the grant; with the browser closed, every direct method still answers |
| **4: edge cases** | `./run-stage4.sh` | 57 unit checks, then 52 end-to-end checks with real Keycloak tokens and Chromium: consent, user tokens, every app above through the page relay, then again through the broker extension. `KEEP=1` leaves the stack up |
| **3: SSO** | `./run-stage3.sh` | Certificate login to Keycloak, real LibreChat over OIDC, the consent dialog inside LibreChat, the relay agent finding its own token, search and fetch as each person, Content Manager, and 7 attacks on caller authentication |
| 2: LibreChat UI | `COMPOSE_FILE=docker-compose.yml:docker-compose.stage2.yml docker compose run --rm tester node t/run2.mjs` | The chat UI driving the broker with email login |
| 1: direct MCP | `docker compose run --rm tester` | Broker behaviour over raw MCP |

`run-stage3.sh` defaults to LibreChat `v0.8.8-rc4` with `OPENID_REUSE_TOKENS=true`. Override with `LIBRECHAT_TAG=...`. On `v0.8.7`, tool calls fail because LibreChat doesn't forward the token.

> Stages 1 and 2 predate the broker's token authentication: they identify users by `X-User-Id` or by email login, which the secured broker now rejects. They're kept for reference; stage 3 is the current suite.

## Offline (OpenShift-style) smoke test

`offline/smoke.sh [image]` runs the production image the way OpenShift does: an arbitrary UID in group 0,
a read-only root filesystem, a writable volume only at `/var/lib/broker`, and **no network**. An egress
guard preloaded into Node records any attempt to resolve or connect to a host the config doesn't name.
`offline/static-scan.sh` checks the shipped code names no outside host. Both run in CI on every push.

The harness itself runs the same production image (as your UID, so it can write `./out`). Set
`HARNESS_UID` if yours isn't 1000.

## App compatibility checks

`appcheck-targets.txt` lists the simulated apps. With the stage 4 stack up (`KEEP=1 ./run-stage4.sh`), run [`appcheck`](../appcheck) against them:

```bash
docker compose up -d pkiapps
docker run --rm --network mcp-broker-test_lab -v "$PWD/../appcheck:/a:ro" -v "$PWD/certs:/certs:ro" \
  -v "$PWD/appcheck-targets.txt:/t.txt:ro" registry.access.redhat.com/ubi9/ubi \
  bash -c 'echo test | /a/appcheck.sh --origin https://chat.lab.test --file /t.txt --cert /certs/alice.p12 --pass --cacert /certs/ca.crt'
```

## Browser policy in the tester

`chrome-policy.json` is set the way a managed desktop would be: auto-select the person's Staff certificate everywhere, but their Ops certificate for `multi.internal.test`, and allow Kerberos for `*.internal.test`. Chromium on Linux only does Kerberos after a profile has seen a `Negotiate` challenge and restarted, so the tests seed `net.received_http_auth_negotiate_headers` in each profile's Local State.

## Clean up

```bash
COMPOSE_FILE=docker-compose.yml:docker-compose.stage2.yml:docker-compose.stage3.yml docker compose --profile test down
COMPOSE_FILE=docker-compose.yml:docker-compose.stage4.yml docker compose --profile test down -v
COMPOSE_FILE=docker-compose.yml:docker-compose.stage4.yml:docker-compose.stage5.yml docker compose --profile test down -v
COMPOSE_FILE=docker-compose.yml:docker-compose.stage4.yml:docker-compose.stage5.yml:docker-compose.stage6.yml docker compose --profile test down -v
```
