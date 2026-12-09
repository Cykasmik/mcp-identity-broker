// Stage 4: every edge case, end to end. Real Keycloak tokens, the real broker over MCP, real
// Chromium with the person's certificates, Kerberos ticket and (phase 2) the broker extension.
import { chromium } from "playwright";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { execSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";

const KC = "https://sso.internal.test:8443/realms/lab";
const BROKER = "https://broker.lab.test/mcp";
const PAGE = "https://page.lab.test/";
const PAT = { alice: "sim-pat-alice-NOT-A-REAL-TOKEN", bob: "sim-pat-bob-NOT-A-REAL-TOKEN" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sh = (c, env) => execSync(c, { stdio: "pipe", env: { ...process.env, ...env } }).toString();

let pass = 0, fail = 0;
function check(name, ok, detail = "") {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? `\n     ${String(detail).slice(0, 600)}` : ""}`);
}

async function token(user) {
  const r = await fetch(`${KC}/protocol/openid-connect/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "password", client_id: "broker-tests", username: user, password: `${user}-lab-password`, scope: "openid email profile" }) });
  const j = await r.json();
  if (!j.access_token) throw new Error(`no token for ${user}: ${JSON.stringify(j)}`);
  return j.access_token;
}

async function mcp(tok, headers = {}) {
  const client = new Client({ name: "stage4", version: "1" });
  await client.connect(new StreamableHTTPClientTransport(new URL(BROKER), { requestInit: { headers: { authorization: `Bearer ${tok}`, ...headers } } }));
  return {
    call: async (name, args = {}) => { const r = await client.callTool({ name, arguments: args }); return { ...r, text: r.content.map((c) => c.text).join("\n") }; },
    close: () => client.close(),
  };
}
const probs = (r) => Object.fromEntries((r.structuredContent?.problems ?? []).map((p) => [p.source, p]));
const hitsOf = (r, src) => (r.structuredContent?.hits ?? []).filter((h) => h.source === src);

async function browser(user, tok, { extension } = {}) {
  const home = `/homes/${user}`, db = `sql:${home}/.pki/nssdb`;
  if (!existsSync(`${home}/.pki/nssdb`)) {
    mkdirSync(`${home}/.pki/nssdb`, { recursive: true });
    sh(`certutil -N -d ${db} --empty-password`);
    sh(`certutil -A -d ${db} -n sim-root -t "C,," -i /certs/ca.crt`);
    sh(`pk12util -i /certs/${user}.p12 -d ${db} -W test`);
    if (existsSync(`/certs/${user}-ops.p12`)) sh(`pk12util -i /certs/${user}-ops.p12 -d ${db} -W test`);
  }
  const ccache = `FILE:${home}/krb5cc`;
  if (user === "alice") sh(`echo alice-krb-lab | kinit alice@LAB.TEST`, { KRB5CCNAME: ccache });
  // Chromium on Linux only loads GSSAPI once a profile has seen a Negotiate challenge and been
  // restarted (Local State net.received_http_auth_negotiate_headers). A desktop that has used
  // any intranet site has it; seed it so the first run behaves like a used profile.
  const dir = `${home}/profile-${extension ? "ext" : "page"}`;
  if (!existsSync(`${dir}/Local State`)) { mkdirSync(dir, { recursive: true }); writeFileSync(`${dir}/Local State`, JSON.stringify({ net: { received_http_auth_negotiate_headers: true } })); }
  const args = ["--no-sandbox"];
  if (extension) args.push(`--disable-extensions-except=${extension}`, `--load-extension=${extension}`);
  const ctx = await chromium.launchPersistentContext(dir, {
    channel: "chromium", headless: true, args, env: { ...process.env, HOME: home, KRB5CCNAME: ccache }, viewport: { width: 1280, height: 860 } });
  const page = ctx.pages()[0] ?? (await ctx.newPage());
  const consoleErr = [];
  page.on("console", (m) => { if (m.type() === "error" || m.type() === "warning") consoleErr.push(m.text().slice(0, 200)); });
  await page.goto(`${PAGE}?token=${encodeURIComponent(tok)}`);
  for (let i = 0; i < 60; i++) {
    const s = await page.evaluate(() => window.__mcpBrokerAgent?.status()).catch(() => null);
    if (s?.connected && (!extension || s.extension)) break;
    await sleep(250);
  }
  return { ctx, page, consoleErr, status: () => page.evaluate(() => window.__mcpBrokerAgent.status()) };
}

// ------------------------------------------------------------------------------------------------
const [ta, tb] = [await token("alice"), await token("bob")];
const alice = await mcp(ta, { "X-Confluence-PAT": PAT.alice, "X-Jira-PAT": PAT.alice });
const bob = await mcp(tb, { "X-Confluence-PAT": PAT.bob, "X-Jira-PAT": PAT.bob });

console.log("--- tools and consent");
const tools = (await (async () => { const c = new Client({ name: "t", version: "1" }); await c.connect(new StreamableHTTPClientTransport(new URL(BROKER), { requestInit: { headers: { authorization: `Bearer ${ta}` } } })); const l = await c.listTools(); await c.close(); return l.tools.map((t) => t.name); })());
check("broker exposes search, fetch, connectors, request_access (and no way to grant consent)", ["search", "fetch", "connectors", "request_access"].every((t) => tools.includes(t)) && !tools.some((t) => /grant|approve|allow/i.test(t)), tools);

let r = await alice.call("search", { query: "roadmap" });
check("before approval, no connector is touched (all consent_required)", (r.structuredContent?.hits ?? []).length === 0 && Object.values(probs(r)).every((p) => p.kind === "consent_required"), r.text.slice(0, 400));
check("without a browser open, the person is told to open LibreChat to approve", /Open or refresh LibreChat/.test(r.text));

const A = await browser("alice", ta);
check("relay agent connected for alice (token from the page)", (await A.status()).connected, A.consoleErr);
r = await alice.call("search", { query: "roadmap" });
const dialog = A.page.locator("#mcp-broker-ui .card");
await dialog.waitFor({ timeout: 5000 }).catch(() => {});
const listed = await A.page.locator("#mcp-broker-ui li").count();
check("search while unapproved opens ONE consent dialog listing every connector", listed === 24, `listed ${listed}`);
await A.page.screenshot({ path: "/out/stage4-consent.png" });
await A.page.locator("#mcp-broker-ui button.primary").click();
await sleep(800);
let c = await alice.call("connectors");
check("alice's approvals recorded (connectors tool)", c.structuredContent.apps.every((a) => a.consent === "allowed"), c.text.slice(0, 300));
r = await bob.call("search", { query: "roadmap", sources: ["confluence"] });
check("alice's approval does not approve anything for bob", probs(r).confluence?.kind === "consent_required");
const ra = await bob.call("request_access", { sources: ["confluence"] });
check("request_access with no browser open can't approve, only explains", /isn't connected/.test(ra.text) && (await bob.call("connectors")).structuredContent.apps.find((a) => a.name === "confluence").consent === "unknown");

console.log("--- user-token apps (direct)");
r = await alice.call("search", { query: "platform roadmap", sources: ["confluence"] });
const ch = hitsOf(r, "confluence");
check("Confluence multi-word CQL search works (no double encoding)", ch.some((h) => h.title === "Platform Roadmap 2027"), r.text);
check("Confluence hits carry an excerpt with highlight markers removed", ch[0]?.snippet && !/@@@/.test(ch[0].snippet) && /roadmap/i.test(ch[0].snippet), JSON.stringify(ch[0]));
let f = await alice.call("fetch", { source: "confluence", id: "65537" });
check("Confluence fetch returns readable text from storage HTML", /broker rollout/.test(f.text) && !/<strong>/.test(f.text), f.text.slice(0, 300));
r = await alice.call("search", { query: "roadmap", sources: ["jira"] });
check("Jira-style app: alice sees her 2 issues", hitsOf(r, "jira").length === 2, r.text);
const noTok = await mcp(ta, { "X-Jira-PAT": "{{JIRA_PAT}}" });
r = await noTok.call("search", { query: "roadmap", sources: ["jira"] });
check("token not filled in LibreChat (literal {{VAR}}) -> no_token, with what to do", probs(r).jira?.kind === "no_token" && /Add it in LibreChat/.test(r.text), r.text);
const badTok = await mcp(ta, { "X-Jira-PAT": "expired-token" });
r = await badTok.call("search", { query: "roadmap", sources: ["jira"] });
check("revoked/expired token -> token_rejected", probs(r).jira?.kind === "token_rejected", r.text);

console.log("--- browser relay apps (page agent, no extension)");
const t0 = Date.now();
r = await alice.call("search", { query: "roadmap" });
const took = Date.now() - t0;
const P = probs(r);
check("records-portal works through alice's browser", hitsOf(r, "records-portal").length === 2, r.text);
check("Content Manager hits map (Results[].RecordTitle.Value)", hitsOf(r, "content-manager").some((h) => /steering committee/.test(h.title)), JSON.stringify(hitsOf(r, "content-manager")));
check("strict CORS app: audit header dropped automatically, search still works", hitsOf(r, "strict-app").length === 2 && /audit header/.test(r.text), r.text.slice(-600));
check("no-CORS app -> cors (told apart from unreachable)", P["nocors-app"]?.kind === "cors", JSON.stringify(P["nocors-app"]));
check("paged app: 3 pages followed, 6 results", hitsOf(r, "paged").length === 6, JSON.stringify(hitsOf(r, "paged").map((h) => h.id)));
check("429 app: retried once and succeeded", hitsOf(r, "ratelimited").length === 1, JSON.stringify(P.ratelimited));
check("slow app -> timeout, without holding up the rest", P["slow-app"]?.kind === "timeout" && took < 15000, `${took}ms ${JSON.stringify(P["slow-app"])}`);
check("oversized response -> too_large", P["large-app"]?.kind === "too_large", JSON.stringify(P["large-app"]));
check("IE-mode page -> unsupported", P["ie-app"]?.kind === "unsupported", JSON.stringify(P["ie-app"]));
check("SignalR page -> unsupported", P["signalr-app"]?.kind === "unsupported", JSON.stringify(P["signalr-app"]));
check("SiteMinder login form -> login_required naming SiteMinder", P["siteminder-app"]?.kind === "login_required" && /SiteMinder/.test(P["siteminder-app"].message), JSON.stringify(P["siteminder-app"]));
check("SAML redirect -> login_required", P["saml-app"]?.kind === "login_required", JSON.stringify(P["saml-app"]));
check("Negotiate with no ticket for that host -> sign-in / Windows login explained", P["fake-negotiate"]?.kind === "login_required" && /Windows login/.test(P["fake-negotiate"].message), JSON.stringify(P["fake-negotiate"]));
check("real Kerberos (SPNEGO) intranet app: alice's ticket used", hitsOf(r, "intranet-kerberos").some((h) => /alice@LAB\.TEST/.test(h.title)), JSON.stringify(P["intranet-kerberos"] ?? hitsOf(r, "intranet-kerberos")));
check("IIS cert-on-/secure under TLS 1.3 -> cert_renegotiation", P["iis-renego"]?.kind === "cert_renegotiation", JSON.stringify(P["iis-renego"]));
check("optional-cert app: certificate offered and used", hitsOf(r, "optional-cert").some((h) => /alice/.test(h.title)), JSON.stringify(P["optional-cert"]));
check("two certs: Ops app got alice's Ops certificate (policy filter)", hitsOf(r, "ops-app").some((h) => /OU=Ops/.test(h.title)), JSON.stringify(P["ops-app"]));
check("plain http app from https page -> mixed_content", P["plain-http"]?.kind === "mixed_content", JSON.stringify(P["plain-http"]));
check("session-cookie app via page -> login_required", P["session-app"]?.kind === "login_required", JSON.stringify(P["session-app"]));
r = await alice.call("search", { query: "asset", sources: ["assets-soap"] });
check("SOAP app: read-only POST search, XML mapped", hitsOf(r, "assets-soap").map((h) => h.id).join() === "00042,00043", r.text);
f = await alice.call("fetch", { source: "assets-soap", id: "00042" });
check("SOAP fetch maps XML content", /Asset text for Asset register 2026/.test(f.text), f.text);
r = await alice.call("search", { query: "fleet", sources: ["fleet-pdf"] });
f = await alice.call("fetch", { source: "fleet-pdf", id: "F-1" });
check("PDF fetched through the browser and read as text", /Fleet report for alice/.test(f.text), f.text.slice(0, 300));
r = await alice.call("search", { query: "depot", sources: ["portal"] });
check("HTML-only portal: results scraped from the table", hitsOf(r, "portal").length === 2, r.text);
f = await alice.call("fetch", { source: "portal", id: hitsOf(r, "portal")[0]?.id ?? "/doc/7" });
check("HTML item read from <main>, scripts and nav dropped", /Visible to alice/.test(f.text) && !/track\(\)/.test(f.text) && !/Home \| Search/.test(f.text), f.text.slice(0, 300));
f = await alice.call("fetch", { source: "records-portal", id: "https://evil.example/x" });
check("fetch can't be pointed at another site", f.isError && /another site/.test(f.text), f.text);

console.log("--- decline and offline");
const B = await browser("bob", tb);
await bob.call("search", { query: "roadmap", sources: ["records-portal"] });
await B.page.locator("#mcp-broker-ui .card").waitFor({ timeout: 5000 }).catch(() => {});
await B.page.locator("#mcp-broker-ui button:not(.primary)").filter({ hasText: "Not now" }).click().catch(() => {});
await sleep(600);
r = await bob.call("search", { query: "roadmap", sources: ["records-portal"] });
check("bob clicked Not now -> told he declined, app not called", probs(r)["records-portal"]?.kind === "consent_required" && /declined/.test(r.text), r.text);
await B.ctx.close();
await A.ctx.close();
await sleep(500);
r = await alice.call("search", { query: "roadmap", sources: ["records-portal"] });
check("alice's browser closed -> offline, with what to do", probs(r)["records-portal"]?.kind === "offline", r.text);

console.log("--- broker browser extension");
let built = false;
for (let i = 0; i < 30 && !built; i++) { built = existsSync("/out/ext/manifest.json"); if (!built) await sleep(500); }
check("extension built from apps.yaml (host permissions = relay app origins only)", built);
if (built) {
  const E = await browser("alice", ta, { extension: "/out/ext" });
  const st = await E.status();
  check("page agent detected the extension", !!st.extension, JSON.stringify(st));
  c = await alice.call("connectors");
  check("connectors tool reports the extension", c.structuredContent.extension === true, c.text.slice(0, 200));
  r = await alice.call("search", { query: "roadmap" });
  const Q = probs(r);
  check("ext: no-CORS app now works", hitsOf(r, "nocors-app").length === 2, JSON.stringify(Q["nocors-app"]));
  check("ext: plain http app now works", hitsOf(r, "plain-http").length === 1, JSON.stringify(Q["plain-http"]));
  check("ext: expired session renewed silently in a background tab", hitsOf(r, "session-app").length === 1 && /renewed in the background/.test(r.text), JSON.stringify(Q["session-app"]));
  check("ext: Negotiate failure now identified as Windows login (headers visible)", Q["fake-negotiate"]?.kind === "windows_login", JSON.stringify(Q["fake-negotiate"]));
  check("ext: records still served as alice", hitsOf(r, "records-portal").length === 2, JSON.stringify(Q["records-portal"]));
  const refused = await E.page.evaluate(() => new Promise((res) => {
    const out = {};
    const on = (ev) => { const d = ev.data; if (d?.source === "mcp-broker-ext" && d.type === "result") { out[d.id] = d.result?.error?.kind; if (Object.keys(out).length === 2) { removeEventListener("message", on); res(out); } } };
    addEventListener("message", on);
    postMessage({ source: "mcp-broker-page", type: "fetch", id: "a", request: { url: "https://records.internal.test:8443/api/search?q=x", method: "POST", body: "{}", timeoutMs: 3000, maxBytes: 1000 } }, location.origin);
    postMessage({ source: "mcp-broker-page", type: "fetch", id: "b", request: { url: "https://example.org/", method: "GET", timeoutMs: 3000, maxBytes: 1000 } }, location.origin);
    setTimeout(() => res(out), 5000);
  }));
  check("ext refuses an undeclared POST and an unlisted host", refused.a === "blocked_host" && refused.b === "blocked_host", JSON.stringify(refused));
  await E.ctx.close();
}

const log = await (await fetch("http://pkiapps.internal.test:8081/")).json();
const asBob = log.filter((l) => l.cn === "bob");
check("audit: every cert-gated request bob's browser made was for an app bob approved (none)", asBob.length === 0, JSON.stringify(asBob.slice(0, 3)));
check("audit: requests arrived with alice's own certificate (CN=alice)", log.filter((l) => l.cn).every((l) => l.cn === "alice"));

for (const x of [alice, bob, noTok, badTok]) await x.close().catch(() => {});
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
