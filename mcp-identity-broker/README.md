# mcp-identity-broker (the broker)

A per-person identity broker that exposes legacy apps to LibreChat over MCP. Every call is
made **as the signed-in person**, with a credential they already have: their own token, or
their own browser (client certificate, smartcard, SSO session, Windows login). No shared
service account, nothing for app teams to build, read-only throughout.

## Tools it gives the model

| Tool | Does |
|---|---|
| `search` | Searches every connector the person has approved, in parallel, each with its own deadline. Returns hits plus a plain-English reason for every source that couldn't answer. Optional `sources` to narrow it. |
| `fetch` | Reads one item from a hit (`source` + `id`). |
| `connectors` | Lists the connectors, how each signs in, and the person's approval status. |
| `request_access` | Opens the approval prompt in the person's LibreChat tab. The model can ask; only the person can approve. |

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
5. The response is decoded by what it really is (JSON, XML/SOAP, HTML, PDF, text), mapped to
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
| `NODE_EXTRA_CA_CERTS` | Internal CA bundle, for direct `user-token` apps on an internal CA |

LibreChat must run v0.8.8 or later with `OPENID_REUSE_TOKENS=true` and send the token (see
[`librechat.yaml.example`](librechat.yaml.example)). v0.8.7 does not forward it on tool calls.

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

The build gives the extension host permissions for exactly the `pki-relay` apps' origins, and a
content script on the LibreChat origin only. It accepts requests only from that page, only for
those origins, and POSTs only to endpoints declared `readOnly`. Deploy it with your browser
management (Chrome/Edge `ExtensionInstallForcelist`), and rebuild with a new `--version` when
`apps.yaml` changes. Without it everything still works through the page; the extension only
widens what's reachable. Per app, `relay: page | extension | auto` (default `auto`: the extension when present).

## apps.yaml reference

```yaml
apps:
  <name>:
    title: Human name shown in the approval dialog
    strategy: user-token | pki-relay        # confluence-pat and browser are accepted aliases
    baseUrl: https://app.example.com         # requests can never leave this origin
    token: { from: X-My-Token, header: Authorization, prefix: "Bearer " }   # user-token only
    relay: auto | page | extension           # pki-relay only
    loginUrl: https://app.example.com/login  # where the extension renews an expired SSO session
    auditHeader: true                        # X-Acting-Via: mcp-identity-broker; user=<email>
    sessionRefresh: true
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
      response:                              # omit to let the broker guess (results/items/Results...)
        list: results                        # JSON/XML path, or CSS selector for HTML rows
        id: content.id                       # paths: a.b.0.c, alternatives a|b, XML attributes @id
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

## Out of scope

Write operations, and strategies that need another team to trust the broker (delegated
certificates, Kerberos constrained delegation). The adapter is built so these can be added as
new strategies without touching the apps already working.
