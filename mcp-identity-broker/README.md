# mcp-identity-broker (the broker)

A per-person identity broker that exposes legacy apps to LibreChat over MCP. Every call is
made **as the signed-in person**, with a credential they already have or sign in for once:
their LibreChat sign-in exchanged for an app token, an OAuth sign-in to the app, their own
browser (client certificate, smartcard, SSO session, Windows login, the app's own MFA page),
their personal access token, or, for the oldest apps, their own username and password. No
shared service account, nothing for app teams to build, read-only throughout.

## Sign-in methods, best to worst

One config schema covers the whole range. For each app the broker uses everything the app's
sign-in server offers and skips what it doesn't, and when a stronger method fails it falls back
to the next one the app allows, telling the person exactly what to do when only they can fix it.

| Method | `strategy` | The person does | Tested against |
|---|---|---|---|
| Token exchange (RFC 8693) or Entra-style on-behalf-of, from the LibreChat sign-in, optionally with an actor token naming the AI agent | `oauth` + `exchange` | nothing | SIMULATED PingFederate, Keycloak standard token exchange |
| CIBA: the sign-in is pushed to the person's phone | `oauth` + `ciba` | taps Approve on their phone | SIMULATED PingFederate (poll mode) |
| OAuth 2.1 code flow: PKCE, PAR, DPoP (with server nonces), `private_key_jwt`, `tls_client_auth` with certificate-bound tokens, RFC 8707 resources, refresh-token rotation, revocation | `oauth` | signs in to the app once (Connect button) | SIMULATED PingFederate (strict profile) |
| Step-up (RFC 9470): API asks for a stronger sign-in (`insufficient_user_authentication`) | `oauth` | confirms with MFA or a passkey (Verify button) | TOTP, WebAuthn passkey |
| Public client (no secret): PKCE + DPoP | `oauth` + `clientAuth: none` | signs in once | SIMULATED PingFederate |
| Device code (RFC 8628), when the broker's redirect URI can't be registered | `oauth` + `flow: device` | enters a code on the sign-in server's page | SIMULATED PingFederate |
| Classic OAuth: no discovery, client secret, short-lived tokens, account picker | `oauth` | signs in once | same server, classic client |
| 2012-era OAuth 2.0: no discovery, no OpenID Connect, `plain` PKCE only, form-encoded answers, errors with HTTP 200, non-rotating refresh | `oauth` + `pkce: plain` + `identityFrom: url` | signs in once | SIMULATED legacy OAuth server |
| Resource-owner password grant (deprecated, but still out there) | `oauth` + `flow: password` | types their password once on a broker page; only tokens are kept | same legacy server |
| Browser relay: client certificate, smartcard, SSO cookie, SAML/OIDC/gateway session, Kerberos | `pki-relay` | nothing (uses their browser) | mTLS apps, SAML/OIDC redirects, SPNEGO, a TLS-terminating gateway that checks the certificate chain and OCSP and forwards the certificate in a header |
| Browser relay with multi-step apps: SharePoint form digest, ASP.NET viewstate, XSRF cookie | `pki-relay` + `prelude` | nothing | SIMULATED SharePoint-style and WebForms apps |
| Browser relay, app's own MFA sign-in page | `pki-relay` (extension) | finishes the sign-in in the tab the extension shows | TOTP page |
| Browser relay, single-page app that keeps its own token (MSAL-style) | `pki-relay` + `appToken` (extension) | nothing, or signs in in the tab shown | SPA signing in with Ping |
| Personal access token | `user-token` | pastes it into LibreChat once | Confluence/Jira-style APIs |
| Own password: Basic, Digest (auto-detected from the 401), Java form login, API-key handshake, behind an authenticating proxy | `password` (+ `session`) | types it once on a broker page | SIMULATED legacy apps |

## Tools it gives the model

| Tool | Does |
|---|---|
| `search` | Searches every connector the person has approved, in parallel, each with its own deadline. Returns hits plus a plain-English reason for every source that couldn't answer. Optional `sources` to narrow it. |
| `fetch` | Reads one item from a hit (`source` + `id`). |
| `connectors` | Lists the connectors, how each signs in, whether it's connected, the person's approval status, the acting agent and the connectors that agent may not use. |
| `request_access` | Opens the approval prompt in the person's LibreChat tab, and returns sign-in links for apps the person must connect. The model can ask; only the person can approve or sign in. |

## How a call runs

1. LibreChat calls `/mcp` with the person's OIDC access token. The broker verifies it
   (signature against the issuer's keys, issuer, expiry, client, and with `BROKER_RESOURCE` set,
   that the token names the broker in `aud` and carries `BROKER_REQUIRED_SCOPES`) and identifies
   the person by email. A token that fails gets a 401 or 403 whose `WWW-Authenticate` header points
   at the broker's RFC 9728 metadata (`/.well-known/oauth-protected-resource/mcp`).
2. **Agent.** The acting AI agent is proven by the key LibreChat sends per MCP server entry
   (`X-Agent-Key`, from LibreChat's own environment), or by the IdP's `act` claim. Without either,
   the call acts as `agents.default`, the least-trusted agent; a name claimed in `X-Agent-Id` is
   ignored, and a wrong key is refused. A call reaches an app only if the person **and** the agent
   may use it.
3. **Consent.** Connectors the person hasn't approved are skipped and a single approval dialog
   opens in their LibreChat tab. Approvals can only be made there, over their authenticated relay socket.
   Apps with `approval.per: request` also ask before **every** call: a dialog in the person's
   LibreChat tab ("LibreChat assistant wants to search for "depot" in Depot ledger", with a 4-digit
   code), or, when the tab isn't open, a CIBA push to their phone with the same text and code.
4. **`user-token` apps:** the broker calls the app directly with the person's own token, which
   LibreChat sends per call from `customUserVars`.
5. **`pki-relay` apps:** the broker parks the call and pushes it down the `/relay` WebSocket to
   the person's LibreChat tab (`frontend/relay-agent.js`). Their browser makes the request, so
   the app sees their certificate, cookies or Kerberos ticket and applies their entitlements.
   With the broker extension installed, the extension's service worker makes it instead: no CORS,
   no mixed-content block, and expired SSO sessions renewed in a background tab.
6. **`oauth` apps:** token exchange first (no prompt, with an actor token naming the agent when
   `exchange.actor` is on), then the person's stored grant (refreshed and rotated as needed), then
   a CIBA push to their phone (`ciba`), else a `connect_required` answer with a sign-in link, also
   shown as a Connect button in their LibreChat tab. Calls carry DPoP proofs or the broker's client
   certificate when the token is bound to them. When the API answers `insufficient_scope`, an
   exchange app re-exchanges once with the wider scope; a connected app sends the person a link
   that asks for it.
7. **`password` apps:** the person's own credentials for that app, entered once on a broker page
   in their browser and sealed in the vault. Basic or Digest is chosen from the app's 401; login
   forms and API-key logins run as `session` steps, renewed when the app says the session is gone.
8. The response is decoded by what it really is (JSON, XML/SOAP, HTML, PDF, text), mapped to
   hits or an item, and returned. Failures are classified, never "error 500".

## What it copes with

| Situation | What the person (and model) is told, or what happens |
|---|---|
| Connector not approved yet / declined | `consent_required`: an approval dialog is open, or "you declined" |
| Token not filled in LibreChat (literal `{{VAR}}`) | `no_token`: where to add it |
| Token revoked or expired | `token_rejected` |
| Browser not connected | `offline`: open or refresh LibreChat |
| App doesn't allow the LibreChat origin | `cors`, told apart from "unreachable" by a second no-cors probe; works with the extension |
| `http://` app from an `https://` page | `mixed_content`; works with the extension |
| Redirect to SSO, login form, SAML auto-post | `login_required`, naming the gateway (SiteMinder, WebSEAL, F5, PingAccess, ADFS, Entra ID, Shibboleth, SAML, OIDC); the extension renews the session once in a background tab |
| Kerberos / NTLM | Works when the browser does Windows login for that host; otherwise `windows_login` (extension) or `login_required` with the allowlist hint (page) |
| IIS asks for the cert only on some paths (renegotiation) | `cert_renegotiation`: what the owner must change |
| Several certificates per person | The browser's `AutoSelectCertificateForUrls` policy picks per app (see harness `chrome-policy.json`) |
| Optional client certificate | Used when the browser offers it |
| Custom audit header trips a CORS preflight | Retried without it, with a note |
| 429 / 503 | One retry after `Retry-After` (≤ 5 s; 1 s when CORS hides the header) |
| Slow app | Its own `timeoutMs`; other sources still answer |
| Huge response | Stopped at `maxBytes`: `too_large` |
| Paged results | `paging` by parameter, by a "next" link in the body, or by the `Link` header |
| SOAP / searches that need a POST | Allowed only when declared `readOnly: true`; the extension enforces the same list |
| PDF documents | Text extracted |
| HTML-only apps | Mapped with CSS selectors; scripts, styles and nav dropped |
| IE-mode / ActiveX pages, SignalR / WebSocket apps | `unsupported`, with why |
| An id or "next" link pointing at another site | Refused (same-origin only) |
| OAuth app not connected, or its grant ended | `connect_required` with a single-use sign-in link (and a Connect button in LibreChat) |
| API wants a stronger sign-in | `step_up_required` naming the level (`acr`), with a link that asks for it |
| Someone else's sign-in link opened, or the wrong account used | Refused: the signed-in account's email must be the person's (`matchIdentity`) |
| Token exchange refused | Falls back to the person's own OAuth grant (`exchange.fallback`), or says it can only work automatically |
| Access token expired or revoked early | Refreshed once (one refresh at a time per person and app, so rotating refresh tokens don't race) |
| Password app not set up, or password changed | `connect_required` with a link to the broker's own entry page; passwords are never asked for in chat |
| Digest nonce went stale | Re-challenged and retried |
| Session cookie or session token used up / expired | Sign-in steps run again once, then retried |
| Form digest, viewstate, XSRF token | Fetched by `prelude` steps before each call; cookies are read by the extension |
| App's own MFA page | Extension shows the person the sign-in tab; `interaction_required` if they don't finish in 45 s (the tab stays open) |
| Single-page app with its own token | Extension opens the app, sees the token it sends its API (or reads it from web storage), and uses it in the browser only |
| Forward proxy that wants credentials | `proxy` with credentials from env vars |
| Workload certificate for the broker itself | `tls` client certificate on direct calls (also binds OAuth tokens, RFC 8705); the chain (leaf + intermediates) is sent, and the files are re-read when they change, so SPIFFE/cert-manager rotation needs no restart |
| SPIFFE identity (X.509-SVID with a `spiffe://` URI SAN) | `tls_client_auth` against a client registered by SAN URI; tokens re-bound to the new SVID after rotation |
| App on a private CA, or whose server certificate is revoked | `tls.caFile` trusts only that bundle; `tls.crlFiles` / `crlUrls` refuse revoked certificates (`unreachable`, "revoked"); a CRL that can't be fetched fails closed |
| Person's certificate revoked (gateway checks OCSP) | `denied`: "your certificate has been revoked" |
| Person's certificate from a CA the app doesn't trust | `denied`: what the app owner must add |
| API wants more scope (`insufficient_scope`) | Exchange apps re-exchange with it once; if the server still won't grant it to this agent: "won't grant … to this agent". Code-flow apps: `connect_required` with a link that asks for the wider scope |
| Agent not allowed an app | `denied`, naming the agent (checked before consent) |
| Person declines a per-request approval (tab or phone) | `denied`: "you declined this request"; no call is made |
| Nobody answers an approval or CIBA push in time | `interaction_required` |
| A gateway (PingAccess-style) in front of the app | The broker sends the person's Ping token; the gateway validates it and injects identity. Headers the broker didn't set never get through |
| Two corporate proxies in a row | `proxy` to the first; the chain is the proxies' business |
| Non-conforming token endpoints | `lenient` (default on) repairs form-encoded bodies, errors returned with 200, a missing or odd `token_type`, comma-separated scopes and string `expires_in` |
| Server offers only `plain` PKCE, or none | `pkce: auto` uses S256 if offered, else plain, else none |
| No ID token, no userinfo (plain OAuth 2.0) | `identityFrom: url` reads the account from an API (`identityPath`) so `matchIdentity` still holds |
| IdP rotates its signing keys, or changes algorithm | The new `kid` is fetched (RS, PS, ES and EdDSA); unknown-`kid` floods are rate-limited by `JWKS_COOLDOWN_SEC` |

## Run

```bash
npm install
npm run build && npm start
```

| Variable | Purpose |
|---|---|
| `OIDC_ISSUER` | Issuer URL, e.g. `https://sso.example.com/realms/main` |
| `OIDC_CLIENT_ID` | LibreChat's client id, checked as `azp` / `aud`. Comma-separate several |
| `JWT_SECRET` | LibreChat's session-token secret, for relay sockets |
| `RELAY_ALLOWED_ORIGINS` | Pages allowed to open the relay socket, comma-separated (LibreChat's origin, e.g. `https://chat.example.com`). Overrides `relay.allowedOrigins`; required for the relay to work |
| `OIDC_EMAIL_VERIFIED` | `require` (default): when the person is identified by email, the token must say `email_verified: true`. `if-present`: refused only when it says false (ADFS and many older IdPs never send it). `off`. Per issuer: `require,https://adfs.example.com/adfs=if-present` |
| *agent keys* | One secret per agent, named by `agents.list.<agent>.keyEnv`; the same value goes in LibreChat's environment |
| `APPS_CONFIG` | Config path (default `apps.yaml`) |
| `CONSENT_STORE` | Overrides `consent.store` |
| `PORT` | Listen port (default 3080; 8080 in the container image) |
| `LOG_LEVEL` | `info` (default), `debug` (adds redacted stack traces), `warn`, `error` |
| `SHUTDOWN_GRACE_SEC` | On SIGTERM, how long to wait for requests and token refreshes in flight (default 20) |
| `NODE_EXTRA_CA_CERTS` | Internal CA bundle, for direct apps and sign-in servers on an internal CA |
| `BROKER_PUBLIC_URL` | Where people's browsers reach the broker (OAuth callback `…/oauth/callback`, connect pages). Overrides `publicUrl` |
| `BROKER_VAULT_KEY` | Secret for the vault holding OAuth grants and app passwords (AES-256-GCM). Without it they're kept in memory only and people reconnect after a restart |
| `VAULT_STORE` | Vault file (default `data/vault.json`) |
| `BROKER_VAULT_KMS` | `vault-transit:<key>`: envelope encryption. The vault's data key is kept only wrapped by the KMS (in `<VAULT_STORE>.dek`) and rewrapped with the newest KMS key version at startup |
| `VAULT_ADDR`, `VAULT_TOKEN` or `VAULT_ROLE_ID` + `VAULT_SECRET_ID`, `VAULT_TRANSIT_MOUNT` | HashiCorp Vault for `vault-transit:` keys (AppRole login preferred; mount default `transit`). Any KMS/HSM with a Transit-style API fits behind the same `Signer` interface |
| `BROKER_RESOURCE` | The broker's own resource id, e.g. `https://broker.example.com/mcp`. When set, tokens must name it in `aud` (MCP authorization) |
| `BROKER_REQUIRED_SCOPES` | Space-separated scopes every MCP token must carry, e.g. `mcp-tools` |
| `TOKEN_SKEW_SEC` | Clock skew allowed on token times (default 30) |
| `JWKS_COOLDOWN_SEC` | Minimum time between JWKS refetches for an unknown `kid` (default 30) |
| `JWKS_PUBLISH_LEAD_SEC` | How long a new KMS signing key is published in the broker's JWKS before it's used (default 70), so servers that cache it see it first |
| *your names* | Client secrets and proxy credentials, named in `apps.yaml` (`clientSecretEnv`, `proxy.usernameEnv`, ...); never in the file |

LibreChat must run v0.8.8 or later with `OPENID_REUSE_TOKENS=true` and send the token (see
[`librechat.yaml.example`](librechat.yaml.example)). v0.8.7 does not forward it on tool calls.
Give the MCP server a `timeout` of at least 120000 ms there: a search can wait while the person
finishes an MFA prompt the extension showed them.

Register `<BROKER_PUBLIC_URL>/oauth/callback` as the redirect URI of each OAuth client the
broker uses. Token exchange needs the sign-in server to trust LibreChat's IdP (Keycloak: standard
token exchange on the broker's client, and the broker's client in the subject token's audience;
Entra: an on-behalf-of app registration; PingFederate: a token exchange processor policy).

## Deploying on OpenShift (including disconnected networks)

- **Image:** `Dockerfile` builds on Red Hat UBI (`BUILDER_IMAGE` / `RUNTIME_IMAGE` build args point at
  your mirror registry; `NPM_REGISTRY` at your npm mirror). Dependencies come only from
  `package-lock.json`, and nothing is downloaded at run time. It runs as any UID in group 0 with a
  read-only root filesystem; the only writable path is `/var/lib/broker` (the vault and consents).
- **Manifests:** [`../deploy/base`](../deploy/base) is a Kustomize base (Deployment, Service, Route,
  PVC, NetworkPolicy, ConfigMaps) to add to the overlay you already use for LibreChat. Secrets
  (`JWT_SECRET`, `BROKER_VAULT_KEY`, agent keys, client secrets, private keys) are referenced, never
  generated.
- **Probes:** `/healthz` (liveness) and `/readyz` (readiness: fails while shutting down, or when the
  data volume isn't writable).
- **Shutdown:** on SIGTERM the broker stops taking work, closes relay sockets (the page agent
  reconnects), and waits up to `SHUTDOWN_GRACE_SEC` for requests and token refreshes in flight, so a
  rotated refresh token is never lost.
- **No call-outs:** the broker talks only to the identity providers, apps, Vault and proxies its
  configuration names. CI runs the image with the network off and fails on any other attempt
  (`harness/offline/smoke.sh`), and checks the shipped code names no outside host.
- **Building the extension offline:** the image includes the extension builder:
  `node extension/build.mjs --apps /etc/broker/apps.yaml ...`.

## Putting the relay agent in LibreChat

The agent is served by the broker at `/agent/relay-agent.js`. It finds the person's token itself
(it calls LibreChat's `/api/auth/refresh` the way LibreChat's own client does), so LibreChat
needs no code change. It only has to be loaded on the LibreChat page, for example by the reverse
proxy in front of LibreChat:

```nginx
location / {
  proxy_pass http://librechat:3080;
  proxy_set_header Accept-Encoding "";
  sub_filter_once on;
  sub_filter '</head>' '<script src="https://broker.example.com/agent/relay-agent.js" data-broker="wss://broker.example.com/relay" defer></script></head>';
}
```

If LibreChat sends a Content-Security-Policy, add the broker to `script-src` and `connect-src`.
Set `relay.allowedOrigins` (or `RELAY_ALLOWED_ORIGINS`) to LibreChat's origin, or the socket is refused.
The test harness injects the script with Playwright instead; the nginx route above is not yet tested.

## The browser extension

For apps that block the LibreChat origin, plain-http apps, and SSO apps whose sessions expire:

```bash
node extension/build.mjs --apps apps.yaml --librechat https://chat.example.com --out extension/dist --version 1.0.0
```

The build gives the extension host permissions for exactly the `pki-relay` apps' hosts (plus a
single-page app and its API for `appToken` apps), and a content script on the LibreChat origin
only. It accepts requests only from that page, only for those origins, and POSTs only to endpoints
declared `readOnly` or to sign-in steps. Permissions: `cookies` (to echo XSRF tokens; if the
browser blocks third-party cookies, the extension lets the app set it in a background tab first),
and `webRequest` + `scripting` only when an `appToken` app is configured (to see the token the
app sends its own API, or read it from web storage; the token never leaves the browser). When
an app's sign-in needs the person, the extension brings its sign-in tab to the front and waits. Deploy it with your browser
management (Chrome/Edge `ExtensionInstallForcelist`), and rebuild with a new `--version` when
`apps.yaml` changes. Without it everything still works through the page; the extension only
widens what's reachable. Per app, `relay: page | extension | auto` (default `auto`: the extension when present).

## apps.yaml reference

```yaml
publicUrl: https://broker.example.com      # or BROKER_PUBLIC_URL
apps:
  <name>:
    title: Human name shown in the approval dialog
    strategy: user-token | pki-relay | oauth | password   # confluence-pat and browser are accepted aliases
    baseUrl: https://app.example.com         # requests can never leave this origin
    token: { from: X-My-Token, header: Authorization, prefix: "Bearer " }   # user-token only
    relay: auto | page | extension           # pki-relay only
    loginUrl: https://app.example.com/login  # where the extension renews an expired SSO session
    auditHeader: true                        # X-Acting-Via: mcp-identity-broker; user=<email>
    sessionRefresh: true
    interactive: true                        # extension: show the sign-in tab if silent renewal fails
    appToken:                                # pki-relay: use the token the app's own SPA holds
      openUrl: https://spa.example.com/
      apiOrigin: https://api.example.com
      storage: { area: sessionStorage, keyPattern: "^msal\\..*accesstoken", path: secret }   # fallback
    oauth:                                   # strategy oauth
      issuer: https://idp.example.com        # discovery; or authorizationEndpoint + tokenEndpoint (+ revocationEndpoint)
      clientId: broker
      clientAuth: private_key_jwt            # none | client_secret_basic | client_secret_post | private_key_jwt | tls_client_auth
      signingKey: vault-transit:broker-signer   # or file:/run/secrets/broker.key (PKCS#8); privateKeyFile still works
      clientSecretEnv: APP_CLIENT_SECRET     # for the client_secret_* methods
      scope: openid email offline_access app.read
      resource: https://api.example.com      # RFC 8707; audience: for servers that want that instead
      acr: mfa                               # ask for this sign-in strength up front
      prompt: select_account
      par: auto                              # auto | always | never   (auto = when the server offers it)
      dpop: auto                             # auto | always | never   (never combined with mTLS binding)
      flow: code                             # code | device (RFC 8628) | password (ROPC, legacy)
      pkce: auto                             # auto | S256 | plain | off
      ciba: off                              # off | fallback (when their browser isn't open) | prefer
      matchIdentity: true                    # the signed-in account's email must be the person's
      identityFrom: auto                     # auto | id_token | userinfo | url
      identityUrl: https://app.example.com/api/user   # with identityFrom: url
      identityPath: "email|mail|userPrincipalName|upn"
      lenient: true                          # repair non-conforming token responses
      interactive: true                      # false: exchange only, never send the person to sign in
      exchange: { style: rfc8693, resource: https://api.example.com, audience: x, scope: y, fallback: true, actor: true }   # style obo = Entra-style; actor: send an actor token naming the agent
    password:                                # strategy password
      scheme: auto                           # auto (from the 401) | basic | digest | steps
      fields: [username, password]
      labels: { password: API key }
    session:                                 # sign-in steps, run once and reused (password or any direct app)
      ttlSec: 900
      renewOn: [401, 419, 440]               # plus any login page
      steps:
        - { path: /login, extract: { csrf: "css:input[name=_csrf]@value" } }
        - { path: /j_security_check, method: POST, body: "_csrf={csrf}&j_username={username}&j_password={password}" }
    proxy: { url: "http://proxy:3128", usernameEnv: PROXY_USER, passwordEnv: PROXY_PASS }
    tls:                                     # broker's own client cert, and how it trusts the app
      certFile: /run/svid/svid.pem           # leaf + intermediates; re-read when it changes
      keyFile: /run/svid/svid.key
      caFile: /etc/pki/app-ca.pem            # trust only this bundle
      crlUrls: [http://pki.example.com/crl/int.crl, http://pki.example.com/crl/root.crl]   # or crlFiles
    approval: { per: request, via: browser-then-ciba, timeoutSec: 60 }   # ask before every call
    timeoutMs: 15000                         # 1000-120000
    maxBytes: 5000000
    maxHits: 20
    search:                                  # optional
      path: "/api/search?q={query}"          # {query} {cql} {id} {limit}; each value encoded once
      method: GET | POST                     # POST requires readOnly: true
      readOnly: true
      body: '{"q":"{query}"}'                # escaped for JSON or XML by contentType
      contentType: application/json
      headers: { X-Requested-With: XMLHttpRequest }
      format: auto | json | xml | html | text | pdf
      cqlTemplate: 'text ~ "{query}"'        # CQL/JQL with {query} quoted correctly, exposed as {cql}
      limit: 15
      paging: { param: page, start: 1, step: 1, maxPages: 3 }   # or next: "_links.next" | "link-header" | "a.next"
      prelude:                               # steps before each call; extracted values usable as {name}
        - { path: /_api/contextinfo, method: POST, extract: { digest: "json:d.GetContextWebInformation.FormDigestValue" } }
        # extract: json:a.b  xml:a.b  css:sel  css:sel@attr  regex:(group)  header:name  cookie:name (extension)
      response:                              # omit to let the broker guess (results/items/Results...)
        list: results                        # JSON/XML path, or CSS selector for HTML rows
        id: content.id                       # paths: a.b.0.c, alternatives a|b, XML attributes @id, cells[Key=Title].Value
        title: title
        url: _links.webui                    # HTML: "css", "@attr" or "css@attr"
        snippet: excerpt
        stripHighlights: true                # removes @@@hl@@@, <em>, <b>, <mark>
    fetch:                                   # required; same keys, plus:
      path: "/api/items/{id}"
      response: { title: title, content: body.storage.value, contentFormat: html }   # content "*" = whole document

relay:
  timeoutMs: 20000
  allowedOrigins: [https://chat.example.com] # only these pages may open the relay socket; ["*"] relaxes it
  allowQueryToken: false                     # true: also accept relay agents older than 2.3 (token in the URL)
consent: { required: true, days: 30, store: data/grants.json }
agents:                                      # AI agents acting through the broker
  keyHeader: X-Agent-Key                     # LibreChat sends the agent's key here, per MCP server entry
  header: X-Agent-Id                         # a claimed agent name: ignored unless trustHeader
  trustHeader: false                         # true: believe the name without a key (anyone with a token could claim any agent)
  default: research                          # calls without a valid key; make it the least-trusted agent
  issuer: https://broker.example.com         # iss of actor tokens (default: publicUrl)
  signingKey: vault-transit:broker-signer    # published at /.well-known/jwks.json
  list:
    assistant: { title: LibreChat assistant, apps: ["*"], keyEnv: ASSISTANT_AGENT_KEY }
    research: { title: Research agent, apps: [ping-actor, pa-ledger], keyEnv: RESEARCH_AGENT_KEY }
approver: { app: ping-ciba, loginHint: email }   # OAuth app whose client sends approval pushes (CIBA)
```

The broker publishes its signing keys at `/.well-known/jwks.json` (public parts only, `max-age=60`).
Register that URL as the `jwks_uri` of the broker's clients at servers that verify its
`private_key_jwt` assertions or actor tokens. When the KMS key rotates, the new version is
published for `JWKS_PUBLISH_LEAD_SEC` before the broker signs with it.

## Caller authentication

The broker never trusts a client-supplied user id. Every MCP call must carry the person's OIDC
access token, verified by the broker itself; `X-User-Id` is ignored for authorisation. Several
issuers can be trusted (`OIDC_ISSUER` comma-separated); discovery tries OpenID Connect, then
RFC 8414. With `BROKER_RESOURCE` set, the broker is a proper MCP-authorization resource server:
audience and scope are checked, and clients are pointed at its protected-resource metadata. When
the person is identified by email, the IdP must vouch for it (`email_verified`, see
`OIDC_EMAIL_VERIFIED`).

Relay sockets are accepted only from the LibreChat origin (`relay.allowedOrigins`). The page agent
sends its token as the first message, never in the URL, and the socket accepts LibreChat's own
session token (HS256, `JWT_SECRET`) or the IdP token, bound to the same email, so a tool call can
only ever reach the browser of the person who made it.

## Relaxing a protection for a system that can't meet it

Legacy identity providers and apps often can't do things the secure way, and reaching them can
matter more. Every protection is on by default, and each has a switch: `OIDC_EMAIL_VERIFIED` per
issuer, `relay.allowQueryToken`, `relay.allowedOrigins: ["*"]`, `agents.trustHeader`, and per app
`oauth.pkce: plain | off`, `oauth.matchIdentity: false` and plain-`http` apps. Whatever is relaxed is
logged at every start as a `security-relaxed` event, so it stays visible without blocking anyone.

## Logs

One JSON object per line (`at`, `level`, `event`, fields). Every call is logged with the verified
person, agent, tool, sources and outcome. Everything passes through one module (`src/log.ts`) that
masks secret-named fields, JWTs, `Bearer` values, `password=` pairs and URL query strings, and caps
long values; stack traces only appear with `LOG_LEVEL=debug`. A lint rule (`no-console`) keeps
every other module going through it.

## What the broker keeps, and how

- **OAuth grants** (refresh token, DPoP key, access token) and **app passwords** live in the
  vault, sealed per person and app with AES-256-GCM; the person and app are bound in, so a
  record copied to another person's slot won't open.
- **Sign-in links** are single-use, expire in 15 minutes and belong to the person they were made
  for. An OAuth sign-in is refused unless the account that signed in has the person's email, so a
  link can't connect one person's account into another's identity. The password page shows who
  it's for.
- **Withdrawing consent** for an app also revokes its OAuth grant at the server and forgets its
  password and session.
- Token-exchange results are cached no longer than the LibreChat token they came from.

## Not covered

Honest limits, so nobody is surprised:

- **Thick clients and terminals**: SAP GUI, Oracle Forms, mainframe 3270/5250, Citrix- or
  RDP-published apps. They don't speak HTTP to a browser; each needs its own adapter.
- **Write operations.** Read-only by design.
- **NTLM/Kerberos from the broker itself** (direct mode). Windows login works through the
  person's browser only; Kerberos constrained delegation needs the domain team.
- **OAuth grants not implemented**: SAML 2.0 bearer assertion (RFC 7522), JWT bearer from a
  person's assertion (RFC 7523 as a user grant), and the implicit grant. CIBA is poll mode only
  (no ping or push delivery). Token exchange and on-behalf-of cover the no-prompt cases.
- **KMS back ends**: HashiCorp Vault Transit is implemented and tested; AWS KMS, Azure Key Vault,
  GCP KMS and PKCS#11 HSMs need a `Signer` (and key-wrap) implementation each.
- **OCSP from the broker itself.** The broker checks server certificates against CRLs; OCSP is
  checked by the gateway in the tested setup, not by the broker.
- **Per-request signing with the person's smartcard** (signed XML/CMS requests). The browser
  presents the certificate at TLS only.
- **MFA that can't be done in a browser tab** (hardware tokens that need a desktop agent).
  Anything the person can complete in a tab works.
