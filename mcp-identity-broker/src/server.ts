import { createServer } from "node:http";
import { mkdirSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { verifier, verifyRelayToken } from "./auth.js";
import { publishedJwks, signer } from "./keys.js";
import express from "express";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { loadConfig } from "./config.js";
import { Pipeline } from "./pipeline.js";
import { ConsentStore } from "./consent.js";
import { BrokerError, describeError } from "./errors.js";
import { RelayHub } from "./relay/hub.js";
import { Tickets } from "./connect.js";
import { OAuthManager } from "./oauth.js";
import { PasswordManager } from "./password.js";
import { Vault } from "./vault.js";
import { agentWarnings, resolveAgent } from "./agents.js";
import { error, log, warn } from "./log.js";

// Crashes are logged (redacted) and end the process, so the platform restarts it cleanly.
process.on("unhandledRejection", (e) => error("unhandled-rejection", { error: e instanceof Error ? e : String(e) }));
process.on("uncaughtException", (e) => { error("uncaught-exception", { error: e }); process.exit(1); });

const config = loadConfig(process.env.APPS_CONFIG ?? "apps.yaml");
const port = Number(process.env.PORT ?? 3080);
const publicUrl = (process.env.BROKER_PUBLIC_URL ?? config.publicUrl ?? `http://localhost:${port}`).replace(/\/+$/, "");
const hub = new RelayHub(config.relay.timeoutMs);
const relayOrigins = process.env.RELAY_ALLOWED_ORIGINS ? process.env.RELAY_ALLOWED_ORIGINS.split(",").map((x) => x.trim()).filter(Boolean) : config.relay.allowedOrigins;
let draining = false;
const consent = new ConsentStore(process.env.CONSENT_STORE ?? config.consent.store, config.consent.days, config.apps);
const vault = new Vault(process.env.VAULT_STORE ?? "data/vault.json");
await vault.ready;
const tickets = new Tickets(publicUrl);
const connected = (user: string, appName: string) => hub.notify(user, { type: "connected", app: appName });
const agents = config.agents;
const oauth = new OAuthManager(config.apps, vault, tickets, connected,
  (name) => agents ? { id: name ?? agents.default, issuer: agents.issuer ?? publicUrl, signingKey: agents.signingKey } : undefined);
// Load every signing key now, so /.well-known/jwks.json publishes them before first use.
for (const a of Object.values(config.apps)) if (a.oauth?.clientAuth === "private_key_jwt" && a.oauth.signingKey) signer(a.oauth.signingKey, a.oauth.privateKeyKid);
if (agents?.signingKey) signer(agents.signingKey);
const mcpResource = process.env.BROKER_RESOURCE ?? `${publicUrl}/mcp`;
const resourceMetadataUrl = `${publicUrl}/.well-known/oauth-protected-resource/mcp`;
const passwords = new PasswordManager(config.apps, vault, tickets, connected);
const pipeline = new Pipeline(config, hub, consent, oauth, passwords);

const app = express();
app.set("trust proxy", false);
app.disable("x-powered-by");
// Count requests in progress, so shutdown can let them finish.
let active = 0;
app.use((_req, res, next) => { active++; res.once("close", () => active--); next(); });
// Connect pages (OAuth sign-in start/finish, password entry) open in the person's own browser.
oauth.routes(app);
passwords.routes(app);
app.use(express.json({ limit: "1mb" }));

/**
 * Stateless MCP over Streamable HTTP. A fresh server+transport per request lets
 * us close over THIS request's headers — that is how each tool call gets the
 * calling user's verified identity and any per-user app tokens LibreChat injects.
 */
app.post("/mcp", async (req, res) => {
  const headers = lowerKeys(req.headers);
  // Identity comes ONLY from a verified OIDC access token (LibreChat sends the signed-in
  // user's token via {{LIBRECHAT_OPENID_ACCESS_TOKEN}}). X-User-Id is ignored for authz.
  const bearer = /^Bearer\s+(.+)$/i.exec(headers["authorization"] ?? "")?.[1];
  const v = await verifier().verify(bearer);
  if (!v.ok) {
    // RFC 9728 / MCP authorization: tell the client where to find out how to get a token for us.
    warn("mcp-unauthenticated", { why: v.reason, ...describeToken(bearer, headers["authorization"]) });
    const scope = v.error === "insufficient_scope" ? `, scope="${verifier().opts.scopes.join(" ")}"` : "";
    res.status(v.error === "insufficient_scope" ? 403 : 401)
      .set("WWW-Authenticate", `Bearer resource_metadata="${resourceMetadataUrl}", error="${v.error}", error_description="${v.reason.replace(/"/g, "'")}"${scope}`)
      .json(jsonRpcError(v.error === "insufficient_scope" ? `Forbidden: the token lacks scope ${verifier().opts.scopes.join(" ")}` : "Unauthenticated: a valid access token for this broker is required"));
    return;
  }
  const who = v.who;
  const userId = who.key;
  // Which agent is acting: proven by the key LibreChat sends for this MCP server entry, else the
  // IdP's own act claim, else the default (least-trusted) agent. A wrong key is refused.
  let agent: string | undefined;
  if (agents) {
    const d = resolveAgent(agents, headers, who.agent);
    if (!d.ok) {
      warn("mcp-agent-refused", { user: userId, why: d.message });
      res.status(d.status).json(jsonRpcError(d.message));
      return;
    }
    agent = d.agent;
    if (d.ignoredClaim) warn("mcp-agent-claim-ignored", { user: userId, claimed: d.ignoredClaim, acting: agent, how: d.how });
  }
  log("mcp", { user: userId, sub: who.subject, agent, method: req.body?.method, tool: req.body?.params?.name });

  const server = new McpServer({ name: "identity-broker", version: "0.5.0" });
  const ctx = { user: userId, headers, agent };

  server.registerTool(
    "search",
    {
      description:
        "Search the person's connected work systems (wikis, records and line-of-business apps) as them. Results only include what they're allowed to see. Each hit has a source and id to pass to fetch. If a source reports it needs approval or sign-in, tell the person exactly what it says.",
      inputSchema: {
        query: z.string().min(1).max(500).describe("What to look for"),
        sources: z.array(z.string()).optional().describe("Limit to these connector names (see the connectors tool). Omit to search everything."),
      },
    },
    async ({ query, sources }) => {
      const { hits, problems, notes } = await pipeline.search(ctx, query, sources);
      const lines = hits.map((h) => `[${h.source}] ${h.title} (id: ${h.id})${h.url ? ` <${h.url}>` : ""}${h.snippet ? ` — ${h.snippet}` : ""}`);
      if (!lines.length) lines.push("No results.");
      if (problems.length) lines.push("", "Sources not searched:", ...problems.map((p) => `- ${p.source} (${p.kind}): ${p.message}`));
      if (notes.length) lines.push("", ...notes.map((n) => `Note: ${n}`));
      return { content: [{ type: "text", text: lines.join("\n") }], structuredContent: { hits, problems, notes } };
    },
  );

  server.registerTool(
    "fetch",
    {
      description: "Read one item returned by search, as the person. Pass the hit's source and id exactly.",
      inputSchema: {
        source: z.string().describe("Connector name from the search result"),
        id: z.string().max(2000).describe("The item id from the search result"),
      },
    },
    async ({ source, id }) => {
      try {
        const r = await pipeline.fetch(ctx, source, id);
        const head = `# ${r.title ?? r.id}\n${r.url ?? ""}\n\n`;
        const tail = r.notes.length ? `\n\n${r.notes.map((n) => `Note: ${n}`).join("\n")}` : "";
        return { content: [{ type: "text", text: head + r.content + tail }], structuredContent: r as unknown as Record<string, unknown> };
      } catch (e) {
        const kind = e instanceof BrokerError ? e.kind : "http";
        return { isError: true, content: [{ type: "text", text: `${source} (${kind}): ${describeError(e)}` }] };
      }
    },
  );

  server.registerTool(
    "connectors",
    {
      description: "List the systems this person can connect, how each signs in, and whether they've approved it. Use when a source is unavailable or the person asks what's connected.",
      inputSchema: {},
    },
    async () => {
      const c = pipeline.connectors(userId, agent);
      const lines = [
        `Browser connected to broker: ${c.browserConnected ? "yes" : "no"}${c.extension ? " (with extension)" : ""}`,
        ...(agent ? [`Acting agent: ${agent}`] : []),
        ...c.apps.map((a) => `- ${a.name}: ${a.title} <${a.url}> — signs in with ${a.signIn}; connection: ${a.connection}; approval: ${a.consent} (${a.approval})${a.agentAllowed ? "" : "; not allowed for this agent"}`),
      ];
      return { content: [{ type: "text", text: lines.join("\n") }], structuredContent: c };
    },
  );

  server.registerTool(
    "request_access",
    {
      description: "Show the person an approval prompt in their LibreChat tab for these connectors. Only the person can approve; this just opens the prompt.",
      inputSchema: { sources: z.array(z.string()).min(1).describe("Connector names") },
    },
    async ({ sources }) => {
      const r = pipeline.requestConsent(userId, sources);
      const links = pipeline.connectLinks(userId, sources);
      const lines = [!r.apps.length
        ? "Those connectors are already approved (or don't exist)."
        : r.shown
          ? `An approval prompt for ${r.apps.join(", ")} is open in the person's LibreChat tab. Ask them to approve it, then try again.`
          : `The person's browser isn't connected to the broker. Ask them to refresh LibreChat; the approval prompt for ${r.apps.join(", ")} will appear.`];
      for (const l of links) lines.push(`${l.name} also needs the person to sign in to it once: ${l.url}`);
      return { content: [{ type: "text", text: lines.join("\n") }], structuredContent: { ...r, connect: links } };
    },
  );

  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => void transport.close());
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

// MCP authorization: protected-resource metadata (RFC 9728), and the broker's public signing keys
// (private_key_jwt client assertions, agent actor tokens) for servers that register a jwks_uri.
const prm = (_req: express.Request, res: express.Response) => void res.set("Cache-Control", "max-age=300").json(verifier().metadata(mcpResource));
app.get("/.well-known/oauth-protected-resource", prm);
app.get("/.well-known/oauth-protected-resource/mcp", prm);
app.get("/.well-known/jwks.json", async (_req, res) => {
  res.set("Cache-Control", "max-age=60").type("application/jwk-set+json").send(JSON.stringify(await publishedJwks()));
});
// Liveness (the process answers) and readiness (vault open, not shutting down) for OpenShift probes.
app.get("/healthz", (_req, res) => res.json({ ok: true, apps: Object.keys(config.apps).length }));
// Can the broker write where it keeps consents and the vault? (A read-only or wrongly owned volume
// would otherwise only show up when someone approves a connector.)
const storeProblems = [process.env.CONSENT_STORE ?? config.consent.store, process.env.VAULT_STORE ?? "data/vault.json"].flatMap((f) => {
  try { mkdirSync(dirname(f), { recursive: true }); const probe = `${dirname(f)}/.write-probe-${process.pid}`; writeFileSync(probe, ""); unlinkSync(probe); return []; }
  catch (e) { return [`${dirname(f)}: ${(e as Error).message}`]; }
});
for (const p of storeProblems) error("store-not-writable", { problem: p });
app.get("/readyz", (_req, res) => {
  const ready = !draining && !storeProblems.length;
  res.status(ready ? 200 : 503).json({ ready, ...(storeProblems.length ? { problems: storeProblems } : {}) });
});
// The page agent LibreChat loads (via a <script> tag or the extension). Contains no secrets.
app.use("/agent", express.static(new URL("../frontend", import.meta.url).pathname, { maxAge: "5m" }));

const http = createServer(app);

// The browser relay shares the same HTTP server, on /relay.
// Replace the default verifier with one that validates a LibreChat session token.
// Withdrawing consent also ends the connection: OAuth grants are revoked, saved passwords and sessions dropped.
hub.attach(http, "/relay", (token) => verifyRelayToken(token), {
  decide: (u, a, allow, days) => { consent.decide(u, a, allow, days); if (!allow) void pipeline.disconnect(u, a); },
  revoke: (u, a) => { consent.revoke(u, a); void pipeline.disconnect(u, a); },
  state: (u) => consent.state(u).map((x) => ({ ...x, connection: config.apps[x.name] ? pipeline.connection(u, config.apps[x.name]) : undefined })),
}, { allowedOrigins: relayOrigins, allowQueryToken: config.relay.allowQueryToken });

// Every relaxed protection is named at startup, so weak spots are visible but never block anyone.
const relaxed: string[] = [];
if (!relayOrigins.length) relaxed.push("relay.allowedOrigins is empty: no browser can connect to the relay (set it to the LibreChat origin)");
if (relayOrigins.includes("*")) relaxed.push("relay.allowedOrigins is *: any web page can open a relay socket");
if (config.relay.allowQueryToken) relaxed.push("relay.allowQueryToken is on: tokens may appear in URLs (proxy logs)");
if (agents) relaxed.push(...agentWarnings(agents));
const ev = verifier().opts.emailVerified;
if (ev && ev.default !== "require") relaxed.push(`OIDC_EMAIL_VERIFIED default is ${ev.default}`);
for (const [iss, m] of Object.entries(ev?.byIssuer ?? {})) if (m !== "require") relaxed.push(`OIDC_EMAIL_VERIFIED is ${m} for ${iss}`);
for (const a of Object.values(config.apps)) {
  if (a.oauth?.pkce === "plain" || a.oauth?.pkce === "off") relaxed.push(`${a.name}: oauth.pkce is ${a.oauth.pkce}`);
  if (a.oauth && a.oauth.matchIdentity === false) relaxed.push(`${a.name}: oauth.matchIdentity is off (any account that signs in is accepted)`);
  if (a.baseUrl.startsWith("http:")) relaxed.push(`${a.name}: plain http (${a.baseUrl})`);
}
if ((process.env.VAULT_ADDR ?? "").startsWith("http:")) relaxed.push("VAULT_ADDR is plain http: Vault logins and key operations travel unencrypted");
for (const r of relaxed) warn("security-relaxed", { setting: r });

http.listen(port, () => log("started", { port, publicUrl, mcp: "/mcp", relay: "/relay", version: "0.5.0" }));

// Graceful shutdown (OpenShift sends SIGTERM): fail readiness, stop taking new work, let refreshes
// already sent finish and be sealed (a used rotating refresh token must not be lost), then exit.
const GRACE_MS = Number(process.env.SHUTDOWN_GRACE_SEC ?? 20) * 1000;
async function shutdown(signal: string) {
  if (draining) return;
  draining = true;
  log("shutdown", { signal, graceSec: GRACE_MS / 1000 });
  hub.close();
  http.close();
  const idle = (async () => { for (const end = Date.now() + GRACE_MS; active > 0 && Date.now() < end;) await new Promise((r) => setTimeout(r, 100)); })();
  const [left] = await Promise.all([oauth.drain(GRACE_MS), idle]);
  if (left) warn("shutdown-refresh-unfinished", { count: left });
  if (active) warn("shutdown-requests-unfinished", { count: active });
  log("stopped", {});
  process.exit(0);
}
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

// --- helpers -------------------------------------------------------------

function lowerKeys(h: Record<string, unknown>): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(h)) {
    out[k.toLowerCase()] = Array.isArray(v) ? v[0] : (v as string | undefined);
  }
  return out;
}

function jsonRpcError(message: string) {
  return { jsonrpc: "2.0", error: { code: -32600, message }, id: null };
}

/** Non-secret facts about a rejected token, for diagnosing auth failures. Never logs the token. */
function describeToken(bearer: string | undefined, raw: string | undefined) {
  if (!raw) return { reason: "no Authorization header" };
  if (!bearer) return { reason: "Authorization is not a Bearer token" };
  if (bearer.split(".").length !== 3) return { reason: "bearer is not a JWT", length: bearer.length };
  try {
    const [h, p] = bearer.split(".").map((x) => JSON.parse(Buffer.from(x, "base64url").toString()));
    return { reason: "verification failed", alg: h.alg, iss: p.iss, azp: p.azp, aud: p.aud, hasEmail: typeof p.email === "string", expIn: typeof p.exp === "number" ? p.exp - Math.floor(Date.now() / 1000) : null };
  } catch {
    return { reason: "malformed JWT" };
  }
}
