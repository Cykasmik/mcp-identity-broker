# mcp-identity-broker

**Let an AI agent read legacy apps you don't control, as the signed-in person, with their own entitlements, and no shared service account.**

A per-user identity broker that exposes legacy, non-standardised internal apps to [LibreChat](https://www.librechat.ai/) over [MCP](https://modelcontextprotocol.io/). Every call runs **as the person asking**, using a credential they can already produce or sign in for once: their LibreChat sign-in exchanged for an app token, an OAuth sign-in to the app (in the browser, by device code, or approved on their phone), the PKI certificate or SSO session already in their browser, their own personal access token, or, for the oldest apps, their own password. The app applies that person's normal permissions, so the agent can never see more than they could by browsing the app themselves. When several AI agents use the broker, each is named to the app, and an agent gets only what both it and the person are allowed.

> **Status: prototype.** Works end to end in a full simulated environment (details below), with known gaps listed honestly. Read-only by design.

## How it works

```mermaid
sequenceDiagram
    autonumber
    actor P as Person (browser with their certificate)
    participant LC as LibreChat
    participant B as Identity broker
    participant C as Confluence
    participant A as Cert-gated app
    participant O as OAuth server + its API

    P->>LC: Signs in through the identity provider (OIDC)
    P-->>B: LibreChat page opens a relay socket (session token verified)
    P->>B: Approves connectors in the consent dialog (once)
    P->>LC: "Find the latest roadmap"
    LC->>B: MCP search, carrying the person's OIDC access token
    B->>B: Verify token, identify the person
    B->>C: REST call with the person's own PAT
    C-->>B: Only pages they can see
    B-->>P: "Fetch this URL" over the person's relay socket
    P->>A: fetch() from their own browser, which presents their certificate
    A-->>P: Only records their certificate is entitled to
    P-->>B: Response
    B->>O: Token exchange: the person's token (+ an actor token naming the agent)
    O-->>B: App token for "person, via agent" (only what both may do)
    B->>O: API call with that token
    O-->>B: Only records the person and agent are both entitled to
    B-->>LC: Merged results, plus a plain-English reason for any source that couldn't answer
```

| Strategy | For | Credential | Who else must act |
|---|---|---|---|
| `oauth` | Apps behind an OAuth or OpenID Connect server, from strict OAuth 2.1 (PingFederate, Entra, Keycloak) down to 2012-era OAuth 2.0 | Token exchange from the LibreChat sign-in (no prompt, optionally naming the agent), or the person's own grant: browser sign-in with PKCE, device code, a push to their phone (CIBA), or the legacy password grant | The sign-in server's admin registers the broker's client (redirect URI or JWKS URL) once |
| `pki-relay` | Apps that trust only the person's browser: client certificate or smartcard, SSO session, Windows login, an app's own MFA page | The person's own browser, via the relay page or the broker extension | Nobody, unless the app blocks the chat site (CORS) and the extension isn't deployed |
| `user-token` | Confluence, Jira and any app that takes a personal token | The person's own token, sent per call by LibreChat | Nobody |
| `password` | Apps that only know usernames and passwords: Basic, Digest, form login, API-key login, behind proxies | The person's own password, typed once on a broker page and sealed in the vault | Nobody |

Adding an app is a config entry in `apps.yaml`, not code: sign-in, paths, response mapping, paging, limits and timeouts per app. Before the agent touches a connector, the person approves it in a dialog inside LibreChat, and can revoke it any time. Sensitive apps can ask for approval before **every** call, in the LibreChat tab or on the person's phone.

## What's in this repo

| Path | What it is |
|---|---|
| [`mcp-identity-broker/`](mcp-identity-broker/) | The broker: TypeScript MCP server, generic adapter, consent, browser relay, `relay-agent.js`, and the MV3 browser extension |
| [`deploy/base/`](deploy/base/) | Kustomize base for OpenShift: Deployment (any UID, read-only root filesystem, probes), Service, Route, PVC, NetworkPolicy |
| [`harness/`](harness/) | A complete simulated environment and test suites: LibreChat, Keycloak SSO with certificate login, a Kerberos KDC, HashiCorp Vault as the KMS, a two-tier PKI with CRLs and OCSP, a simulated PingFederate, PingAccess-style and TLS-terminating gateways, chained proxies, simulated Confluence, Jira and 30-odd awkward legacy apps, a scripted LLM |
| [`appcheck/`](https://github.com/Cykasmik/appcheck) | Submodule: [appcheck](https://github.com/Cykasmik/appcheck), which tells you whether a real app will work, and what to ask its owner for |

## Tested

Everything below ran against **simulated** paid and internal systems: a stand-in CA in place of Entrust, PingFederate and PingAccess stand-ins (PingFederate built on the OpenID-certified `oidc-provider`), Confluence and Jira REST doubles, cert-gated apps, and a scripted LLM. LibreChat, Keycloak, HashiCorp Vault, OpenSSL (OCSP, CRLs), MIT Kerberos, Apache, MongoDB, nginx and Chromium are the real thing.

| Suite | Result |
|---|---|
| **Stage 3:** certificate sign-in to Keycloak, LibreChat over OIDC, consent dialog in LibreChat, search and fetch as alice and as bob (each sees only their own entitlements), Content Manager | ✅ 13 of 13 on LibreChat v0.8.8-rc4 |
| **Attacks:** no token, spoofed `X-User-Id`, forged signature, `alg=none`, wrong token type, `?userId=` on the relay, expired token | ✅ 7 of 7 refused |
| **Stage 4: edge cases** with real Keycloak tokens and Chromium: consent (one dialog, per-person, decline, the model can't approve), user tokens (missing, revoked), CORS vs unreachable, audit header fallback, paging, 429 retry, timeouts, size limits, SOAP read-only POST, PDF, HTML scraping, IE mode, SignalR, SiteMinder, SAML, real Kerberos/SPNEGO, IIS renegotiation under TLS 1.3, optional certs, two certs per person, mixed content, session-cookie apps, offline browser, and the extension (CORS-free, http, silent SSO renewal, refuses unlisted hosts and undeclared POSTs) | ✅ 52 of 52 |
| **Stage 5: every sign-in method, best to worst:** token exchange and on-behalf-of with no prompt; OAuth 2.1 with PAR, DPoP and `private_key_jwt`; someone else's sign-in link refused; classic OAuth with rotating refresh; certificate-bound tokens; step-up to TOTP and a passkey; Basic, Digest, form and API-key logins, a proxied app; SharePoint digest, WebForms viewstate, XSRF cookies, an app's own MFA page, a single-page app's own token; consent revocation revokes the grant | ✅ 53 of 53 |
| **Stage 6: agents, MCP authorization, PKI and keys:** audience/scope checks and RFC 9728 metadata on the broker; agents proven by a key (a claimed agent name without it is ignored, a wrong key refused); actor tokens and the person-plus-agent intersection; per-agent allowlists; incremental scope; public client, device code, CIBA to a phone; per-request approval in the tab and on the phone; a PingAccess-style gateway ignoring a forged identity header; revoked server certificate (CRL); a 2012-era OAuth server and the password grant; two proxies in a row; SPIFFE SVID rotation without restart; TLS-terminating gateway with chain + OCSP; Keycloak signing-key rotation; Vault Transit envelope encryption and signing-key rotation, pre-published in the broker's JWKS | ✅ 48 of 48 |
| **Offline, OpenShift-style:** the production image as an arbitrary UID with a read-only root filesystem and no network; probes, metadata and the page agent answer; a relay socket from another origin is refused; SIGTERM shuts down cleanly; no attempt to reach any host the config doesn't name; no secrets in the logs | ✅ 7 of 7 (every push, in CI) |
| **Unit:** encoding, JSON/XML/HTML/PDF mapping, gateway fingerprints, error classification, vault sealing, OAuth response repair, key signers, token verification (rotation, algorithms, audience, scope, `email_verified`), agent keys, log redaction | ✅ 57 of 57 |
| [appcheck](https://github.com/Cykasmik/appcheck) against all 21 simulated apps | ✅ correct verdicts on RHEL 9 (bash), PowerShell 7 and Chromium |

## Known gaps

- **Loading the relay agent into LibreChat** is documented (a reverse-proxy `sub_filter`, see the broker README) but only tested by injecting it with Playwright.
- **Chromium on Linux skips Kerberos on a profile's very first `Negotiate` challenge** and only does it after a restart (it records `net.received_http_auth_negotiate_headers` in Local State first). Windows is not affected. The harness seeds that setting.
- **Through the page, CORS hides `WWW-Authenticate` and `Retry-After`,** so a Windows-login failure reads as "sign-in needed (or Windows login)" and 429s retry after a default second. The extension sees both.
- **Session-cookie apps need the extension** for the silent renewal; the page relay can only report `login_required`.
- **WebSocket/SignalR and IE-mode apps** are detected and explained, not read. They need dedicated adapters.
- **Not yet run on real Windows**: Windows certificate store, smartcard PIN prompts, Edge, Windows PowerShell 5.1, Git Bash.
- **Only simulated identity products.** PingFederate and PingAccess behaviour comes from stand-ins built to their documented behaviour; Entra on-behalf-of is simulated too.
- **KMS:** only HashiCorp Vault Transit is implemented. AWS KMS, Azure Key Vault, GCP KMS and PKCS#11 HSMs each need a small adapter.
- **CIBA** is poll mode only. **OCSP** is checked by gateways, not by the broker itself (the broker uses CRLs).
- **Not implemented:** SAML 2.0 bearer assertions (RFC 7522), thick clients (SAP GUI, 3270, Citrix), write operations.

## Deploying

To deploy next to LibreChat on OpenShift, follow [RUNBOOK.md](RUNBOOK.md): numbered steps, each with a check, plus a troubleshooting table. AI agents start from [AGENTS.md](AGENTS.md).

## Quick start (simulated environment)

Needs Docker with Compose, about 8 GB of free RAM, and internet access for the first image pulls.

```bash
git clone --recurse-submodules https://github.com/Cykasmik/mcp-identity-broker.git
cd mcp-identity-broker/harness
./gen-certs.sh      # simulated PKI, never committed
./run-stage6.sh     # agents, MCP authorization, CIBA, device flow, gateways, PKI (CRL/OCSP/SPIFFE), Vault KMS, JWKS rotation
./run-stage5.sh     # every sign-in method from OAuth 2.1 down to passwords
./run-stage4.sh     # every edge case: Keycloak tokens, broker, 25 simulated apps, Kerberos, Chromium, extension
./run-stage3.sh     # Keycloak SSO + real LibreChat + broker + attacks, end to end
```

See [`harness/README.md`](harness/README.md) for each stage and what it proves.

## Security notes

- Runs on OpenShift and in disconnected networks: UBI image built from mirrors, any UID, read-only root filesystem, and no outbound calls except to the systems its config names (checked in CI with the network off).
- Read-only: the broker exposes `search` and `fetch` only. POST is allowed only for endpoints declared `readOnly: true` (searches over POST, SOAP), and the extension enforces the same list.
- Requests can't leave an app's configured origin: ids and "next" links pointing elsewhere are refused.
- Consent is per person and per connector, can only be given in the person's own LibreChat tab, and expires. Apps can also require approval of each request, with a code shown in the tab or on the phone.
- Every MCP call carries the person's own OIDC token, verified by the broker (signature, issuer, expiry, client, and the broker's audience and scope). A client-supplied user id is never trusted.
- Agents are proven by a key from LibreChat's environment, never named by the model or the caller; without a key a call acts as the least-trusted agent, and each agent has its own app allowlist.
- The relay socket only accepts LibreChat's page (Origin check), and the token travels in the first message, not the URL.
- Every protection is on by default; for a legacy system that can't meet one it can be relaxed per app or identity provider, and every relaxation is logged at startup.
- Logs are JSON lines through one redacting module: no tokens, secrets, cookies or URL query strings.
- What the broker keeps: OAuth grants and app passwords, sealed per person and app (AES-256-GCM), with the data key optionally held only wrapped by a KMS. Personal tokens arrive per call from LibreChat, and certificates and Kerberos tickets never leave the person's machine. Its signing keys can live in the KMS, never in broker memory.
- Sign-in links are single-use, short-lived and bound to the person; the account that signs in must be the person's, so nobody can connect their account into someone else's identity.
- All certificates, keys and secrets in the harness are throwaway test values for the simulated lab.
- A general "read as this person" capability is powerful: prompt injection in one document could steer the agent to read things the person never asked about. Keep host allowlists, per-connector consent, read-only access and audit logging, and get security sign-off before pointing it at real data.
