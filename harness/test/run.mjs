import { chromium } from "playwright";
import { execSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdirSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const BROKER = process.env.BROKER ?? "http://broker.internal.test:3080";
const PAGE = process.env.PAGE ?? "http://librechat.internal.test:3080/";
const SECRET = process.env.JWT_SECRET;
const PAT = { alice: "sim-pat-alice-NOT-A-REAL-TOKEN", bob: "sim-pat-bob-NOT-A-REAL-TOKEN" };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (id, secret = SECRET) => { const hp = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ id, exp: Math.floor(Date.now() / 1000) + 900 })}`; return `${hp}.${createHmac("sha256", secret).update(hp).digest("base64url")}`; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `\n      ${String(detail).replace(/\n/g, "\n      ")}` : ""}`); };

async function mcp(userId, pat, fn) {
  const headers = {}; if (userId) headers["X-User-Id"] = userId; if (pat) headers["X-Confluence-PAT"] = pat;
  const t = new StreamableHTTPClientTransport(new URL(`${BROKER}/mcp`), { requestInit: { headers } });
  const c = new Client({ name: "harness", version: "0" }); c.onerror = () => {};
  await c.connect(t);
  try { return await fn(c); } finally { await c.close().catch(() => {}); }
}
const tool = (userId, pat, name, args) => mcp(userId, pat, async (c) => {
  const r = await c.callTool({ name, arguments: args });
  return { text: r.content?.map((x) => x.text).join("\n") ?? "", sc: r.structuredContent, isError: !!r.isError };
});
const ids = (r, src) => (r.sc?.hits ?? []).filter((h) => h.source === src).map((h) => h.id).sort().join(",");
const applog = async (reset) => (await fetch(`http://pkiapps.internal.test:8081/${reset ? "__reset" : ""}`)).json();

// --- browsers: one real Chromium per user, each with its own NSS store ------------
const sh = (c) => execSync(c, { stdio: "pipe" }).toString();
async function browserFor(user, withCert, token) {
  const home = `/homes/${user}`, db = `sql:${home}/.pki/nssdb`;
  mkdirSync(`${home}/.pki/nssdb`, { recursive: true });
  sh(`certutil -N -d ${db} --empty-password`);
  sh(`certutil -A -d ${db} -n sim-entrust-root -t "C,," -i /certs/ca.crt`);
  if (withCert) sh(`pk12util -i /certs/${user}.p12 -d ${db} -W test`);
  const ctx = await chromium.launchPersistentContext(`${home}/profile`, { channel: "chromium", headless: true, args: ["--no-sandbox"], env: { ...process.env, HOME: home } });
  const page = ctx.pages()[0] ?? (await ctx.newPage());
  const wsEvents = [];
  page.on("websocket", (ws) => { wsEvents.push("open"); ws.on("close", () => wsEvents.push("close")); });
  const consoleErrors = [];
  page.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
  await page.goto(`${PAGE}?token=${encodeURIComponent(token)}`);
  return { ctx, page, wsEvents, consoleErrors };
}

// ------------------------------------------------------------------------------
const hz = await fetch(`${BROKER}/healthz`).then((r) => r.json());
check("broker /healthz", hz.ok === true);

const tools = await mcp("alice", PAT.alice, (c) => c.listTools());
check("MCP initialize + tools/list exposes search and fetch", tools.tools.map((t) => t.name).sort().join() === "fetch,search", tools.tools.map((t) => t.name).join());
const noUser = await fetch(`${BROKER}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
check("MCP call without X-User-Id is rejected (400)", noUser.status === 400);

// Before any browser is connected
let r = await tool("alice", PAT.alice, "search", { query: "roadmap" });
check("no browser tab: PKI apps degrade with 'not connected' note, Confluence still answers",
  ids(r, "confluence") !== "" && /records-portal: Your browser is not connected/.test(r.text), r.text);

const A = await browserFor("alice", true, jwt("alice"));
const B = await browserFor("bob", true, jwt("bob"));
const C = await browserFor("carol", false, jwt("carol"));   // signed in, but no client cert
const X = await browserFor("mallory", false, jwt("alice", "wrong-secret")); // forged token claiming alice
await sleep(2500);
check("relay socket accepted for valid LibreChat-style JWT", A.wsEvents.join() === "open", A.wsEvents.join());
check("relay socket closed for forged JWT", X.wsEvents.includes("close"), X.wsEvents.slice(0, 4).join());

// --- Confluence PAT strategy ---
r = await tool("alice", PAT.alice, "search", { query: "roadmap" });
check("confluence: alice single-word search sees ENG + HR pages", ids(r, "confluence") === "65537,98305", r.text);
const snippetless = (r.sc?.hits ?? []).filter((h) => h.source === "confluence").every((h) => h.snippet === undefined);
check("confluence: hits carry a snippet (broker reads `excerpt`)", !snippetless, "content/search returns content objects, which have no excerpt field");
r = await tool("bob", PAT.bob, "search", { query: "roadmap" });
check("confluence: bob (no HR space access) sees only ENG page", ids(r, "confluence") === "65537", ids(r, "confluence"));
r = await tool("alice", PAT.alice, "search", { query: "quarterly budget" });
check("confluence: multi-word query 'quarterly budget' finds the page", ids(r, "confluence") === "98305", `confluence ids: [${ids(r, "confluence")}]`);
r = await tool("alice", PAT.alice, "search", { query: 'say "hi"' });
check("confluence: query containing quotes does not break CQL", !/confluence: /.test(r.text), r.text.split("\n").filter((l) => /confluence/.test(l)).join(" | "));
r = await tool("alice", PAT.alice, "fetch", { source: "confluence", id: "65537" });
check("confluence: fetch returns title, web URL and tag-stripped body", !r.isError && /Platform Roadmap 2027/.test(r.text) && /display\/ENG/.test(r.text) && !/<p>|&nbsp;/.test(r.text), r.text);
r = await tool("bob", PAT.bob, "fetch", { source: "confluence", id: "98305" });
check("confluence: bob cannot fetch HR page", r.isError, r.text);
r = await tool("alice", "not-a-real-token", "search", { query: "roadmap" });
check("confluence: bad PAT gives 're-issue your PAT' note, other sources unaffected", /confluence: Confluence rejected the token \(401\)/.test(r.text) && ids(r, "records-portal") !== "", r.text);
r = await tool("alice", undefined, "search", { query: "roadmap" });
check("confluence: missing PAT gives 'No Confluence Personal Access Token' note", /No Confluence Personal Access Token/.test(r.text));

// --- PKI relay strategy ---
await applog(true);
r = await tool("alice", PAT.alice, "search", { query: "roadmap" });
check("pki: alice sees both records (incl. restricted) and claims doc", ids(r, "records-portal") === "REC-1001,REC-2002" && ids(r, "claims-app") === "D-77", r.text);
let log = await applog();
const gets = log.filter((l) => l.method === "GET" && l.host === "records.internal.test");
check("pki: app saw alice's own cert (CN=alice) + X-Acting-Via marker", gets.length > 0 && gets.every((l) => l.cn === "alice" && l.actingVia === "mcp-identity-broker"), JSON.stringify(gets));
const pre = log.filter((l) => l.method === "OPTIONS");
console.log(`INFO  CORS preflights seen by mTLS app: ${pre.length}; cert on preflight: ${[...new Set(pre.map((l) => l.cn ?? "none"))].join(",")}`);
await applog(true);
r = await tool("bob", PAT.bob, "search", { query: "roadmap" });
log = await applog();
check("pki: bob's call ran in bob's browser (CN=bob) and omits the restricted record", ids(r, "records-portal") === "REC-1001" && log.filter((l) => l.method === "GET").every((l) => l.cn === "bob"), r.text);
r = await tool("bob", PAT.bob, "fetch", { source: "records-portal", id: "REC-2002" });
check("pki: bob fetching restricted record -> 'denied the request as you (403)'", r.isError && /denied the request as you \(403\)/.test(r.text), r.text);
r = await tool("alice", PAT.alice, "fetch", { source: "records-portal", id: "REC-2002" });
check("pki: alice fetches restricted record content", !r.isError && /risk register/.test(r.text), r.text.slice(0, 200));
r = await tool("alice", PAT.alice, "fetch", { source: "claims-app", id: "D-77" });
check("pki: claims-app fetch works (name -> title)", !r.isError && /Claim 77/.test(r.text));
r = await tool("alice", PAT.alice, "search", { query: 'R&D "plan"' });
check("pki: query with & and quotes is encoded correctly", ids(r, "claims-app") === "D-78", r.text);
r = await tool("alice", PAT.alice, "search", { query: "roadmap" });
check("pki: app with no CORS headers degrades with the CORS note", /nocors-app: nocors-app did not allow the LibreChat origin \(CORS\)/.test(r.text), r.text.split("\n").at(-1));
check("pki: app that allow-lists origin only (not the X-Acting-Via header) works", ids(r, "strict-app") !== "", r.text.split("\n").at(-1));
r = await tool("carol", undefined, "search", { query: "roadmap" });
check("pki: user with no client cert gets an accurate reason (not 'CORS')", !/did not allow the LibreChat origin \(CORS\)/.test(r.text.split("\n").find((l) => /records-portal/.test(l)) ?? r.text), r.text.split("\n").at(-1));
r = await tool("dave", undefined, "fetch", { source: "records-portal", id: "REC-1001" });
check("pki: user with no open tab -> 'not connected to the relay'", r.isError && /not connected to the relay/.test(r.text), r.text);
r = await tool("alice", PAT.alice, "fetch", { source: "nope", id: "1" });
check("unknown source -> clean tool error", r.isError && /Unknown app 'nope'/.test(r.text), r.text);

// --- trust boundary probe ---
await applog(true);
r = await tool("alice", undefined, "fetch", { source: "records-portal", id: "REC-2002" }); // caller proves nothing; just names alice
log = await applog();
check("SECURITY: unauthenticated caller cannot read as alice by setting X-User-Id", r.isError, `broker returned alice's restricted record to an unauthenticated caller (app saw CN=${log.find((l) => l.method === "GET")?.cn})`);

// concurrency: 20 parallel searches split across two users stay isolated
await applog(true);
const par = await Promise.all(Array.from({ length: 20 }, (_, i) => tool(i % 2 ? "bob" : "alice", i % 2 ? PAT.bob : PAT.alice, "search", { query: "roadmap" })));
check("20 parallel searches: every result matches the caller's own entitlements",
  par.every((p, i) => ids(p, "records-portal") === (i % 2 ? "REC-1001" : "REC-1001,REC-2002") && ids(p, "confluence") === (i % 2 ? "65537" : "65537,98305")));

for (const b of [A, B, C, X]) await b.ctx.close();
const failed = results.filter((x) => !x.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
if (failed.length) console.log("FAILED:\n - " + failed.map((f) => f.name).join("\n - "));
process.exit(0);
