import { createServer } from "node:http";
import { verifyOidc, verifyRelayToken } from "./auth.js";
import express from "express";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { loadConfig } from "./config.js";
import { Pipeline } from "./pipeline.js";
import { ConsentStore } from "./consent.js";
import { BrokerError, describeError } from "./errors.js";
import { RelayHub } from "./relay/hub.js";

const config = loadConfig(process.env.APPS_CONFIG ?? "apps.yaml");
const hub = new RelayHub(config.relay.timeoutMs);
const consent = new ConsentStore(process.env.CONSENT_STORE ?? config.consent.store, config.consent.days, config.apps);
const pipeline = new Pipeline(config, hub, consent);

const app = express();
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
  const who = await verifyOidc(bearer);
  if (!who) {
    console.warn(JSON.stringify({ at: new Date().toISOString(), event: "mcp-unauthenticated", ...describeToken(bearer, headers["authorization"]) }));
    res.status(401).set("WWW-Authenticate", 'Bearer error="invalid_token"').json(jsonRpcError("Unauthenticated: a valid OIDC access token is required"));
    return;
  }
  const userId = who.key;
  console.log(JSON.stringify({ at: new Date().toISOString(), event: "mcp", user: userId, sub: who.subject, method: req.body?.method, tool: req.body?.params?.name }));

  const server = new McpServer({ name: "identity-broker", version: "0.2.0" });
  const ctx = { user: userId, headers };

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
      const c = pipeline.connectors(userId);
      const lines = [
        `Browser connected to broker: ${c.browserConnected ? "yes" : "no"}${c.extension ? " (with extension)" : ""}`,
        ...c.apps.map((a) => `- ${a.name}: ${a.title} <${a.url}> — signs in with ${a.signIn}; approval: ${a.consent}`),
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
      const text = !r.apps.length
        ? "Those connectors are already approved (or don't exist)."
        : r.shown
          ? `An approval prompt for ${r.apps.join(", ")} is open in the person's LibreChat tab. Ask them to approve it, then try again.`
          : `The person's browser isn't connected to the broker. Ask them to refresh LibreChat; the approval prompt for ${r.apps.join(", ")} will appear.`;
      return { content: [{ type: "text", text }], structuredContent: r };
    },
  );

  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => void transport.close());
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.get("/healthz", (_req, res) => res.json({ ok: true, apps: Object.keys(config.apps).length }));
// The page agent LibreChat loads (via a <script> tag or the extension). Contains no secrets.
app.use("/agent", express.static(new URL("../frontend", import.meta.url).pathname, { maxAge: "5m" }));

const http = createServer(app);

// The browser relay shares the same HTTP server, on /relay.
// Replace the default verifier with one that validates a LibreChat session token.
hub.attach(http, "/relay", (token) => verifyRelayToken(token), consent);

const port = Number(process.env.PORT ?? 3080);
http.listen(port, () => console.log(`identity-broker on :${port} (MCP /mcp, relay /relay)`));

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
