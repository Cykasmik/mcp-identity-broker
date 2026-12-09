# mcp-identity-broker

A per-user identity broker that exposes legacy, non-standardised apps to
LibreChat over MCP. Every call is made **as the signed-in user**, using a
credential that user can already produce. No shared service account, no app
team required to build anything, read-only throughout.

Covers two strategies today:

| Strategy        | App                         | Credential                         | Who else must act |
|-----------------|-----------------------------|------------------------------------|-------------------|
| `confluence-pat`| Confluence Data Center      | User's own Personal Access Token   | Nobody but the user |
| `pki-relay`     | Any Entrust-cert-gated app  | User's browser cert, via the relay | Nobody — unless the app blocks the LibreChat origin (see CORS) |

## How a call runs

1. User signs into LibreChat; the model calls `search` or `fetch`.
2. LibreChat calls the broker's `/mcp` with `X-User-Id` and, for Confluence,
   the user's PAT in a header.
3. **Confluence:** broker calls the REST API with that PAT. Confluence enforces
   the user's own permissions.
4. **PKI apps:** broker parks the call and pushes it down the `/relay`
   WebSocket to the user's LibreChat tab (`frontend/relay-agent.js`). The tab
   does `fetch(url, {credentials:'include'})`, the TLS layer presents the
   Entrust cert, and the response comes back. The app's own PKI check applies
   that user's entitlements.

## The one limit on the PKI path: CORS

For the page's JS to **read** a cross-origin response, the app must return the
LibreChat origin in `Access-Control-Allow-Origin` (with
`Access-Control-Allow-Credentials: true`). Apps that don't will surface as
`Sources unavailable: <app>: ... did not allow the LibreChat origin (CORS)`.

That is a one-line config change for the app owner — the only thing you ever
need to ask them for, and far easier than "integrate with me". Apps that are
same-origin or already CORS-permissive need nothing.

## Run

```bash
npm install
npm run build && npm start      # or: npm run dev
```

Config lives in `apps.yaml` — adding an app is a config entry, not code.

## Caller authentication

The broker never trusts a client-supplied user id. Every MCP call must carry the signed-in
user's OIDC access token, which the broker verifies itself (signature against the issuer's
published keys, issuer, expiry, and that it was issued to LibreChat). The user is identified
by the token's `email` claim; `X-User-Id` is ignored for authorisation.

Relay sockets accept LibreChat's own session token (HS256, `JWT_SECRET`) or the IdP token
when LibreChat reuses OIDC tokens, and are bound to the same email. A tool call can therefore
only ever be relayed to the browser of the person who made it.

| Variable | Purpose |
|---|---|
| `OIDC_ISSUER` | Issuer URL, e.g. `https://sso.example.com/realms/main` |
| `OIDC_CLIENT_ID` | LibreChat's client id (checked as `azp` / `aud`) |
| `JWT_SECRET` | LibreChat's session-token secret, for relay sockets |
| `APPS_CONFIG`, `PORT` | Config path (default `apps.yaml`), listen port (default 3080) |

LibreChat must run with `OPENID_REUSE_TOKENS=true` and send the token (see
`librechat.yaml.example`). Tested working on LibreChat v0.8.8-rc4; v0.8.7 does not forward
the token on tool calls.

Each call is logged as JSON with the verified user and tool; rejected calls log why, never the token.

## Before production

- Serve `frontend/relay-agent.js` from LibreChat and set `window.__BROKER_WS__` and the
  session token. LibreChat does not expose its token to page scripts, so this needs a small
  LibreChat change.
- Merge `librechat.yaml.example` into your `librechat.yaml`.
- Add per-user consent for each connector, and a host allowlist in `relay-agent.js`.

## Deliberately out of scope

Write operations. Proxy-chain / delegated-cert / Kerberos strategies (they
need another team to trust the broker). The pipeline is built to add these as
new strategies later without touching the apps already working.
