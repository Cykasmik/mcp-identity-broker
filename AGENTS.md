# Instructions for AI agents

## Deploying the broker

To deploy or run the broker next to LibreChat on OpenShift, follow [RUNBOOK.md](RUNBOOK.md)
step by step. Do each step's **Check** before moving on. When a check fails, use the runbook's
"If something goes wrong" table. If the problem isn't listed, stop and report the exact command and
output to the human.

## Rules

- **Ask, don't guess.** Hostnames, issuers, client ids, registries and secrets come from the human.
- **No secrets in git.** Create them with `oc create secret` only.
- **Don't relax protections on your own.** `OIDC_EMAIL_VERIFIED`, `relay.allowedOrigins: ["*"]`,
  `relay.allowQueryToken`, `agents.trustHeader`, `oauth.pkce: plain|off`, `oauth.matchIdentity: false`
  and plain `http` apps all need the human's OK. Once on, each is logged as `security-relaxed`.
- **Config, not code.** A deploy problem is fixed in `apps.yaml`, env values or manifests. Don't
  edit `mcp-identity-broker/src/` to get a deploy working.
- **Read-only by design.** Don't add write operations or POST endpoints without `readOnly: true`.

## Where things are

| Path | What |
|---|---|
| `RUNBOOK.md` | Step-by-step OpenShift deploy next to LibreChat |
| `mcp-identity-broker/README.md` | Full reference: env variables, `apps.yaml` keys, sign-in methods |
| `mcp-identity-broker/librechat.yaml.example` | LibreChat `mcpServers` entry with agents and per-user tokens |
| `deploy/base/` | Kustomize base the runbook copies into LibreChat's overlay |
| `appcheck/` | Submodule: checks which apps the broker can read. Its own RUNBOOK.md; use before writing `apps.yaml` |
| `harness/` | Simulated test lab (Docker). Not needed for a deploy |

## Working on the code

From `mcp-identity-broker/`: `npm ci`, then `npm run build` and `npm run lint`. Unit tests and the live stages are in `harness/` (see its README).
Log only through `src/log.ts`, never with `console`.
