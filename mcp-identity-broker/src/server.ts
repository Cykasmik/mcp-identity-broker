import { createServer } from "node:http";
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
  const userId = headers["x-user-id"];
  if (!userId) {
    res.status(400).json(jsonRpcError("Missing X-User-Id header"));
    return;
  }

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
hub.attach(http, "/relay", (token) => verifyLibreChatSession(token));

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

/**
 * TODO: verify the LibreChat-issued session/JWT and return its user id.
 * Must match the X-User-Id that LibreChat sends on MCP calls, so the relay
 * socket and the tool call resolve to the same person. Returning null closes
 * the socket. The dev fallback in hub.ts trusts ?userId= and must not ship.
 */
async function verifyLibreChatSession(token: string | undefined): Promise<string | null> {
  if (!token) return null;
  // e.g. jwt.verify(token, process.env.JWT_SECRET!).id
  return null;
}
