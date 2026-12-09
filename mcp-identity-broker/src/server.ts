import { createServer } from "node:http";
import { verifyOidc, verifyRelayToken } from "./auth.js";
import express from "express";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { loadConfig } from "./config.js";
import { Pipeline } from "./pipeline.js";
import { RelayHub } from "./relay/hub.js";

const config = loadConfig(process.env.APPS_CONFIG ?? "apps.yaml");
const hub = new RelayHub(config.relay.timeoutMs);
const pipeline = new Pipeline(config, hub);

const app = express();
app.use(express.json({ limit: "1mb" }));

/**
 * Stateless MCP over Streamable HTTP. A fresh server+transport per request lets
 * us close over THIS request's headers — that is how each tool call gets the
 * calling user's id and their Confluence PAT, injected by LibreChat.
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

  const server = new McpServer({ name: "identity-broker", version: "0.1.0" });

  server.registerTool(
    "search",
    {
      description:
        "Search across connected systems (Confluence, records, line-of-business apps) as the signed-in user. Returns only what that user is permitted to see. Use before fetch.",
      inputSchema: { query: z.string().describe("What to look for") },
    },
    async ({ query }) => {
      const { hits, errors } = await pipeline.search(userId, headers, query);
      const lines = hits.map(
        (h) => `[${h.source}] ${h.title} (id: ${h.id})${h.snippet ? ` — ${h.snippet}` : ""}`,
      );
      if (errors.length) lines.push("", "Sources unavailable: " + errors.join("; "));
      return {
        content: [{ type: "text", text: lines.join("\n") || "No results." }],
        structuredContent: { hits, errors },
      };
    },
  );

  server.registerTool(
    "fetch",
    {
      description:
        "Fetch the full content of one item returned by search, as the signed-in user. Pass the source (app name) and the item id.",
      inputSchema: {
        source: z.string().describe("App name from the search result, e.g. 'confluence'"),
        id: z.string().describe("The item id from the search result"),
      },
    },
    async ({ source, id }) => {
      const r = await pipeline.fetch(userId, headers, source, id);
      const header = `# ${r.title ?? r.id}\n${r.url ?? ""}\n\n`;
      return {
        content: [{ type: "text", text: header + r.content }],
        structuredContent: r as unknown as Record<string, unknown>,
      };
    },
  );

  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => void transport.close());
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.get("/healthz", (_req, res) => res.json({ ok: true }));

const http = createServer(app);

// The browser relay shares the same HTTP server, on /relay.
// Replace the default verifier with one that validates a LibreChat session token.
hub.attach(http, "/relay", (token) => verifyRelayToken(token));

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
