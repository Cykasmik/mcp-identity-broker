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
| Token exchange (RFC 8693) or Entra-style on-behalf-of, from the LibreChat sign-in | `oauth` + `exchange` | nothing | SIMULATED PingFederate, Keycloak standard token exchange |
| OAuth 2.1 code flow: PKCE, PAR, DPoP (with server nonces), `private_key_jwt`, `tls_client_auth` with certificate-bound tokens, RFC 8707 resources, refresh-token rotation, revocation | `oauth` | signs in to the app once (Connect button) | SIMULATED PingFederate (strict profile) |
| Step-up (RFC 9470): API asks for a stronger sign-in (`insufficient_user_authentication`) | `oauth` | confirms with MFA or a passkey (Verify button) | TOTP, WebAuthn passkey |
| Classic OAuth: no discovery, client secret, short-lived tokens, account picker | `oauth` | signs in once | same server, classic client |
| Browser relay: client certificate, smartcard, SSO cookie, SAML/OIDC/gateway session, Kerberos | `pki-relay` | nothing (uses their browser) | mTLS apps, SAML/OIDC redirects, SPNEGO |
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
| `connectors` | Lists the connectors, how each signs in, whether it's connected, and the person's approval status. |
| `request_access` | Opens the approval prompt in the person's LibreChat tab, and returns sign-in links for apps the person must connect. The model can ask; only the person can approve or sign in. |

## How a call runs

1. LibreChat calls `/mcp` with the person's OIDC access token. The broker verifies it
   (signature against the issuer's keys, issuer, expiry, client) and identifies the person by email.
2. **Consent.** Connectors the person hasn't approved are skipped and a single approval dialog
   opens in their LibreChat tab. Approvals can only be made there, over their authenticated relay socket.
3. **`user-token` apps:** the broker calls the app directly with the person's own token, which
   LibreChat sends per call from `customUserVars`.
4. **`pki-relay` apps:** the broker parks the call and pushes it down the `/relay` WebSocket to
   the person's LibreChat tab (`frontend/relay-agent.js`). Their browser makes the request, so
   the app sees their certificate, cookies or Kerberos ticket and applies their entitlements.
   With the broker extension installed, the extension's service worker makes it instead: no CORS,
   no mixed-content block, and expired SSO sessions renewed in a background tab.
5. **`oauth` apps:** token exchange first (no prompt), then the person's stored grant (refreshed
   and rotated as needed), else a `connect_required` answer with a sign-in link, also shown as a
   Connect button in their LibreChat tab. Calls carry DPoP proofs or the broker's client
   certificate when the token is bound to them.
6. **`password` apps:** the person's own credentials for that app, entered once on a broker page
   in their browser and sealed in the vault. Basic or Digest is chosen from the app's 401; login
   forms and API-key logins run as `session` steps, renewed when the app says the session is gone.
7. The response is decoded by what it really is (JSON, XML/SOAP, HTML, PDF, text), mapped to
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
| Workload certificate for the broker itself | `tls` client certificate on direct calls (also binds OAuth tokens, RFC 8705) |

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
| `APPS_CONFIG` | Config path (default `apps.yaml`) |
| `CONSENT_STORE` | Overrides `consent.store` |
| `PORT` | Listen port (default 3080) |
| `NODE_EXTRA_CA_CERTS` | Internal CA bundle, for direct apps and sign-in servers on an internal CA |
| `BROKER_PUBLIC_URL` | Where people's browsers reach the broker (OAuth callback `…/oauth/callback`, connect pages). Overrides `publicUrl` |
| `BROKER_VAULT_KEY` | Secret for the vault holding OAuth grants and app passwords (AES-256-GCM). Without it they're kept in memory only and people reconnect after a restart |
| `VAULT_STORE` | Vault file (default `data/vault.json`) |
| *your names* | Client secrets and proxy credentials, named in `apps.yaml` (`clientSecretEnv`, `proxy.usernameEnv`, ...); never in the file |

LibreChat must run v0.8.8 or later with `OPENID_REUSE_TOKENS=true` and send the token (see
[`librechat.yaml.example`](librechat.yaml.example)). v0.8.7 does not forward it on tool calls.
Give the MCP server a `timeout` of at least 120000 ms there: a search can wait while the person
finishes an MFA prompt the extension showed them.

Register `<BROKER_PUBLIC_URL>/oauth/callback` as the redirect URI of each OAuth client the
broker uses. Token exchange needs the sign-in server to trust LibreChat's IdP (Keycloak: standard
token exchange on the broker's client, and the broker's client in the subject token's audience;
Entra: an on-behalf-of app registration; PingFederate: a token exchange processor policy).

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
      privateKeyFile: /run/secrets/broker.key   # PKCS#8 PEM; privateKeyKid optional
      clientSecretEnv: APP_CLIENT_SECRET     # for the client_secret_* methods
      scope: openid email offline_access app.read
      resource: https://api.example.com      # RFC 8707; audience: for servers that want that instead
      acr: mfa                               # ask for this sign-in strength up front
      prompt: select_account
      par: auto                              # auto | always | never   (auto = when the server offers it)
      dpop: auto                             # auto | always | never   (never combined with mTLS binding)
      matchIdentity: true                    # the signed-in account's email must be the person's
      interactive: true                      # false: exchange only, never send the person to sign in
      exchange: { style: rfc8693, resource: https://api.example.com, audience: x, scope: y, fallback: true }   # style obo = Entra-style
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
    tls: { certFile: /run/secrets/broker.crt, keyFile: /run/secrets/broker.key }   # broker's own client cert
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

relay: { timeoutMs: 20000 }
consent: { required: true, days: 30, store: data/grants.json }
```

## Caller authentication

The broker never trusts a client-supplied user id. Every MCP call must carry the person's OIDC
access token, verified by the broker itself; `X-User-Id` is ignored for authorisation. Relay
sockets accept LibreChat's own session token (HS256, `JWT_SECRET`) or the IdP token, bound to
the same email, so a tool call can only ever reach the browser of the person who made it.
Every call is logged as JSON with the verified user, tool, sources and outcome; never a token.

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
- **OAuth grants not implemented**: device code, CIBA, SAML 2.0 bearer assertion (RFC 7522),
  and the implicit / password grants (deprecated). Token exchange and on-behalf-of cover the
  no-prompt cases.
- **Per-request signing with the person's smartcard** (signed XML/CMS requests). The browser
  presents the certificate at TLS only.
- **MFA that can't be done in a browser tab** (hardware tokens that need a desktop agent).
  Anything the person can complete in a tab works.
