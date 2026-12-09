# mcp-identity-broker

**Let an AI agent read legacy apps you don't control, as the signed-in person, with their own entitlements, and no shared service account.**

A per-user identity broker that exposes legacy, non-standardised internal apps to [LibreChat](https://www.librechat.ai/) over [MCP](https://modelcontextprotocol.io/). Every call runs **as the person asking**, using a credential they can already produce: their own personal access token, or the PKI certificate already in their browser. The app applies that person's normal permissions, so the agent can never see more than they could by browsing the app themselves.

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

    P->>LC: Signs in through the identity provider (OIDC)
    P-->>B: LibreChat page opens a relay socket (session token verified)
    P->>LC: "Find the latest roadmap"
    LC->>B: MCP search, carrying the person's OIDC access token
    B->>B: Verify token, identify the person
    B->>C: REST call with the person's own PAT
    C-->>B: Only pages they can see
    B-->>P: "Fetch this URL" over the person's relay socket
    P->>A: fetch() from their own browser, which presents their certificate
    A-->>P: Only records their certificate is entitled to
    P-->>B: Response
    B-->>LC: Merged results, plus any "source unavailable" reasons
```

| Strategy | For | Credential | Who else must act |
|---|---|---|---|
| `confluence-pat` | Confluence Data Center | The person's own Personal Access Token | Nobody |
| `pki-relay` | Any app gated by a personal client certificate | The certificate in the person's browser | Nobody, unless the app blocks the chat site (CORS) |

Adding an app is a config entry in `apps.yaml`, not code.

## What's in this repo

| Path | What it is |
|---|---|
| [`mcp-identity-broker/`](mcp-identity-broker/) | The broker: TypeScript MCP server, strategies, browser relay, `relay-agent.js` |
| [`harness/`](harness/) | A complete simulated environment and test suites: LibreChat, Keycloak SSO with certificate login, simulated Confluence and cert-gated apps, a scripted LLM |
| [`appcheck/`](https://github.com/Cykasmik/appcheck) | Submodule: [appcheck](https://github.com/Cykasmik/appcheck), which tells you whether a real app will work with the relay, and what to ask its owner for |

## Tested

Everything below ran against **simulated** paid and internal systems: a stand-in CA in place of Entrust, a Confluence Data Center REST double, cert-gated apps, and a scripted LLM. LibreChat, Keycloak, MongoDB, nginx and Chromium are the real thing.

| Scenario | Result |
|---|---|
| Person signs into LibreChat through Keycloak using only their client certificate | ✅ |
| Broker verifies the person's OIDC token on every MCP call | ✅ (LibreChat v0.8.8-rc4) |
| Search and fetch across Confluence and cert-gated apps, as alice and as bob | ✅ each sees only their own entitlements |
| Restricted record requested by someone not entitled to it | ✅ refused by the app, reported to the person |
| Attacks: no token, spoofed `X-User-Id`, forged signature, `alg=none`, wrong token type, `?userId=` on the relay, expired token | ✅ 7 of 7 refused |
| 20 parallel searches split across two people | ✅ no cross-over |

## Known gaps

Found by the test suites and **not yet fixed**:

- **Multi-word Confluence searches return nothing.** The query is URL-encoded inside the CQL and then encoded again.
- **Confluence hits have no snippet.** The broker reads `excerpt`, which `/rest/api/content/search` doesn't return.
- **Unusual response shapes are dropped silently.** For example Content Manager's `Results` / `Uri` / `RecordTitle.Value`. Needs config-driven response mapping.
- **A person with no certificate is told "CORS".** Every browser fetch failure is reported as a CORS block.
- **The `X-Acting-Via` audit header forces a CORS preflight,** so app owners must allow that header as well as the origin.
- **No consent step yet.** Each person should approve each connector before the agent uses it.
- **Login-then-cookie apps** (SAML, OIDC or a login page, then a session cookie) and **Windows-login apps** can't be reached through a page relay. A managed browser extension is the likely next step.
- **LibreChat doesn't expose its session token to page scripts,** so wiring `relay-agent.js` into LibreChat needs a small LibreChat change. The harness injects it.

## Quick start (simulated environment)

Needs Docker with Compose, about 6 GB of free RAM, and internet access for the first image pulls.

```bash
git clone --recurse-submodules https://github.com/Cykasmik/mcp-identity-broker.git
cd mcp-identity-broker/harness
./gen-certs.sh      # simulated PKI, never committed
./run-stage3.sh     # Keycloak SSO + LibreChat + broker + attacks, end to end
```

See [`harness/README.md`](harness/README.md) for each stage and what it proves.

## Security notes

- The broker is read-only: strategies implement `search` and `fetch` only, and the relay only issues `GET`.
- The broker holds no credentials. PATs arrive per call from LibreChat, and certificates never leave the person's machine.
- All certificates, keys and secrets in the harness are throwaway test values for the simulated lab.
- A general "read as this person" capability is powerful: prompt injection in one document could steer the agent to read things the person never asked about. Keep host allowlists, per-connector consent, read-only access and audit logging, and get security sign-off before pointing it at real data.
