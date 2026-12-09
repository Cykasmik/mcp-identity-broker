import { createHash, timingSafeEqual } from "node:crypto";
import type { AgentsConfig } from "./config.js";

/**
 * Which AI agent is acting on this call.
 *
 * The agent is proven, not claimed: each agent's MCP server entry in LibreChat sends its own secret
 * key (from LibreChat's environment), and the key decides the agent. Without a valid key the call
 * acts as `agents.default` (configure that as the least-trusted agent). An agent name sent in
 * `agents.header` is ignored unless `trustHeader` relaxes this. The IdP's own `act` claim is
 * believed, since the IdP signed it.
 */
export type AgentDecision =
  | { ok: true; agent: string; how: "key" | "act" | "header" | "default"; ignoredClaim?: string }
  | { ok: false; status: 403; message: string };

const digest = (s: string) => createHash("sha256").update(s).digest();
const same = (a: string, b: string) => timingSafeEqual(digest(a), digest(b)); // constant time, any length

export function resolveAgent(
  cfg: AgentsConfig,
  headers: Record<string, string | undefined>,
  actClaim: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
): AgentDecision {
  const key = headers[cfg.keyHeader.toLowerCase()]?.trim();
  const claimed = headers[cfg.header.toLowerCase()]?.trim() || undefined;
  if (key) {
    for (const [name, a] of Object.entries(cfg.list)) {
      const expected = a.keyEnv ? env[a.keyEnv] : undefined;
      if (expected && same(key, expected)) {
        if (claimed && claimed !== name) return { ok: true, agent: name, how: "key", ignoredClaim: claimed };
        return { ok: true, agent: name, how: "key" };
      }
    }
    return { ok: false, status: 403, message: "Unknown agent key." };
  }
  if (actClaim) {
    if (!cfg.list[actClaim]) return { ok: false, status: 403, message: `Unknown agent '${actClaim}'.` };
    return { ok: true, agent: actClaim, how: "act" };
  }
  if (claimed && cfg.trustHeader) {
    if (!cfg.list[claimed]) return { ok: false, status: 403, message: `Unknown agent '${claimed}'.` };
    return { ok: true, agent: claimed, how: "header" };
  }
  return { ok: true, agent: cfg.default, how: "default", ...(claimed && claimed !== cfg.default ? { ignoredClaim: claimed } : {}) };
}

/** Startup checks: keys that aren't set, and relaxed settings worth seeing in the log. */
export function agentWarnings(cfg: AgentsConfig, env: NodeJS.ProcessEnv = process.env): string[] {
  const out: string[] = [];
  if (cfg.trustHeader) out.push(`agents.trustHeader is on: the agent name in ${cfg.header} is believed from any caller with a valid token`);
  for (const [name, a] of Object.entries(cfg.list)) {
    if (a.keyEnv && !env[a.keyEnv]) out.push(`agent '${name}': ${a.keyEnv} is not set, so nobody can act as this agent by key`);
    if (!a.keyEnv && name !== cfg.default && !cfg.trustHeader) out.push(`agent '${name}' has no keyEnv: reachable only through the IdP's act claim`);
  }
  return out;
}
