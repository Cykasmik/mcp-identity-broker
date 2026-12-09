# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's **Report a vulnerability** button on this
repository's Security tab, not in a public issue. Include what you found, how to reproduce it, and
the version or commit. You'll get an acknowledgement, and a fix or a plan, as soon as possible.

## Scope

In scope: the broker (`mcp-identity-broker/`), its page agent and browser extension, and the
deployment files in `deploy/`. The `harness/` simulators are test doubles with deliberately weak,
fake credentials; problems in them are not vulnerabilities unless they hide a broker bug.

## Supported versions

Only the latest commit on `main` gets fixes. The project is a prototype.

## Design notes for reviewers

- Every MCP call carries the person's own OIDC token, verified by the broker; a client-supplied user
  id is never trusted. The acting agent is proven by a key from LibreChat's environment.
- Protections are on by default. Where a legacy system can't meet one, it can be relaxed per app or
  per identity provider; every relaxed setting is logged at startup (`security-relaxed`).
- Logs go through one module that redacts tokens, secrets, cookies and URL query strings.
- The broker makes no outbound calls except to the identity providers and apps its configuration
  names; CI checks this with the network switched off.
