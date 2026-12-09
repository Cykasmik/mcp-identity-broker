// Stage 6, live: AI agent identity, MCP authorization, per-request approval (browser and phone),
// CIBA, device flow, public client, incremental scope, a 2012-era OAuth server, gateways, a
// two-hop proxy chain, a two-tier PKI with CRL + OCSP, SPIFFE rotation, KMS-held keys and key
// rotation on both sides (Keycloak's and the broker's own). Real Keycloak, real Vault, real
// Chromium, the real broker over MCP; Ping, gateways and legacy apps are SIMULATED.
import { chromium } from "playwright";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { execSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";

const KC = "https://sso.internal.test:8443/realms/lab";
const KCA = "https://sso.internal.test:8443";
const BROKER = "https://broker.lab.test";
const PAGE = "https://page.lab.test/";
const PING = "https://ping.internal.test:9031";
const VAULT = "http://vault.internal.test:8200";
const PW = { alice: "alice-legacy-pw-NOT-SECRET", bob: "bob-legacy-pw-NOT-SECRET" };
const PING_PW = { alice: "alice-ping-password", bob: "bob-ping-password" };
const APPS = 12;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sh = (c) => execSync(c, { stdio: "pipe" }).toString();
const jwtHeader = (t) => JSON.parse(Buffer.from(t.split(".")[0], "base64url").toString());

let pass = 0, fail = 0;
function check(name, ok, detail = "") {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? `\n     ${String(detail).slice(0, 700)}` : ""}`);
}

async function token(user, scope = "openid email profile mcp-tools") {
  const r = await fetch(`${KC}/protocol/openid-connect/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "password", client_id: "broker-tests", username: user, password: `${user}-lab-password`, scope }) });
  const j = await r.json();
  if (!j.access_token) throw new Error(`no token for ${user}: ${JSON.stringify(j)}`);
  return j.access_token;
}
// What LibreChat sends per MCP server entry: the agent's key from its own environment.
const AGENT_KEYS = { assistant: "assistant-agent-key-NOT-SECRET", research: "research-agent-key-NOT-SECRET" };
async function mcp(tok, agent = "assistant", extra = {}) {
  const client = new Client({ name: "stage6", version: "1" });
  const headers = { authorization: `Bearer ${tok}`, ...(agent ? { "x-agent-key": AGENT_KEYS[agent] } : {}), ...extra };
  await client.connect(new StreamableHTTPClientTransport(new URL(`${BROKER}/mcp`), { requestInit: { headers } }));
  return {
    call: async (name, args = {}) => { const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 180000 }); return { ...r, text: r.content.map((c) => c.text).join("\n") }; },
    close: () => client.close(),
  };
}
const probs = (r) => Object.fromEntries((r.structuredContent?.problems ?? []).map((p) => [p.source, p]));
const hitsOf = (r, src) => (r.structuredContent?.hits ?? []).filter((h) => h.source === src);
const titles = (r, src) => hitsOf(r, src).map((h) => h.title).join(" | ");
const linkIn = (text, kind) => (new RegExp(`https://broker\\.lab\\.test/${kind}/[\\w-]+`).exec(text) ?? [])[0];

async function browser(user, tok) {
  const home = `/homes/${user}`, db = `sql:${home}/.pki/nssdb`;
  if (!existsSync(`${home}/.pki/nssdb`)) {
    mkdirSync(`${home}/.pki/nssdb`, { recursive: true });
    sh(`certutil -N -d ${db} --empty-password`);
    sh(`certutil -A -d ${db} -n sim-root -t "C,," -i /certs/ca.crt`);
    sh(`pk12util -i /certs/${user}.p12 -d ${db} -W test`);
  }
  const ctx = await chromium.launchPersistentContext(`${home}/profile6`, { channel: "chromium", headless: true, args: ["--no-sandbox"], env: { ...process.env, HOME: home }, viewport: { width: 1280, height: 860 } });
  const page = ctx.pages()[0] ?? (await ctx.newPage());
  await page.goto(`${PAGE}?token=${encodeURIComponent(tok)}`);
  for (let i = 0; i < 60; i++) {
    const s = await page.evaluate(() => window.__mcpBrokerAgent?.status()).catch(() => null);
    if (s?.connected) break;
    await sleep(250);
  }
  return { ctx, page };
}
async function approveConsent(B) {
  await B.page.locator("#mcp-broker-ui .card").first().waitFor({ timeout: 8000 }).catch(() => {});
  const n = await B.page.locator("#mcp-broker-ui #slot .card li").count();
  await B.page.locator("#mcp-broker-ui #slot .card button.primary").click().catch(() => {});
  await sleep(700);
  return n;
}
async function clickConnect(B, app) {
  const btn = B.page.locator(`#mcp-broker-ui .toast button[data-app="${app}"]`);
  await btn.waitFor({ timeout: 8000 });
  const [popup] = await Promise.all([B.ctx.waitForEvent("page", { timeout: 10000 }), btn.click()]);
  await popup.waitForLoadState("domcontentloaded").catch(() => {});
  return popup;
}
/** Drive SIMULATED Ping sign-in (and the device-flow confirm page) until the broker says done. */
async function pingSignIn(popup, user) {
  const seen = [];
  for (let i = 0; i < 14; i++) {
    await popup.waitForLoadState("domcontentloaded").catch(() => {});
    const body = await popup.locator("body").innerText({ timeout: 8000 }).catch(() => "");
    if (/is connected|different account|wasn't connected|didn't complete|Sign-in Success|Couldn't confirm/i.test(body)) { seen.push("done"); return { body, seen }; }
    if (await popup.locator("button[autofocus]").count() && /Confirm Device/.test(body)) { seen.push("device-confirm"); await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click("button[autofocus]")]); continue; }
    if (await popup.locator(`#pick-${user}`).count()) { seen.push("picker"); await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click(`#pick-${user}`)]); continue; }
    if (await popup.locator("#signon").count()) {
      seen.push("password");
      await popup.fill("#username", user); await popup.fill("#password", PING_PW[user]);
      await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click("#signon")]); continue;
    }
    await sleep(500);
  }
  return { body: await popup.locator("body").innerText().catch(() => ""), seen };
}
/** The person's phone: list pending push requests, and answer one. */
const phoneAuth = (u) => ({ authorization: `Basic ${Buffer.from(`${u}:${PING_PW[u]}`).toString("base64")}` });
async function phoneWait(u, match, ms = 30000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(500)) {
    const r = await (await fetch(`${PING}/mobile/pending`, { headers: phoneAuth(u) })).json();
    const hit = r.requests.find((x) => match.test(x.binding ?? ""));
    if (hit) return hit;
  }
  return null;
}
const phoneAnswer = (u, id, decision) => fetch(`${PING}/mobile/${decision}/${id}`, { method: "POST", headers: phoneAuth(u) }).then((r) => r.json());
const vault = (m, p, b) => fetch(`${VAULT}/v1/${p}`, { method: m, headers: { "x-vault-token": "lab-root-NOT-SECRET", "content-type": "application/json" }, body: b ? JSON.stringify(b) : undefined });

// =================================================================================================
console.log("--- MCP authorization (RFC 9728): the broker is a protected resource with its own audience");
const prm = await (await fetch(`${BROKER}/.well-known/oauth-protected-resource/mcp`)).json();
check("protected-resource metadata names the resource, the IdP and the scope", prm.resource === `${BROKER}/mcp` && prm.authorization_servers?.includes(KC) && prm.scopes_supported?.[0] === "mcp-tools", JSON.stringify(prm));
const noAud = await token("alice", "openid email profile");
const r401 = await fetch(`${BROKER}/mcp`, { method: "POST", headers: { authorization: `Bearer ${noAud}`, "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
const www = r401.headers.get("www-authenticate") ?? "";
check("a valid Keycloak token that doesn't name the broker in aud -> 401 pointing at the metadata", r401.status === 401 && www.includes(`resource_metadata="${BROKER}/.well-known/oauth-protected-resource/mcp"`) && /audience/.test(www), `${r401.status} ${www}`);
const [ta, tb, tc, td] = [await token("alice"), await token("bob"), await token("carol"), await token("dave")];
const alice = await mcp(ta), bob = await mcp(tb), carol = await mcp(tc), dave = await mcp(td);
const aliceResearch = await mcp(ta, "research");
let rogue = "";
try { const x = await mcp(ta, null, { "x-agent-key": "guessed-key" }); await x.call("connectors"); rogue = "accepted"; } catch (e) { rogue = String(e.message); }
check("a wrong agent key -> refused (not treated as the default agent)", /403|Unknown agent key/i.test(rogue), rogue);
// Someone calling the broker directly with their own token, claiming the trusted agent by name:
const claimer = await mcp(ta, null, { "x-agent-id": "assistant" });
const claimed = await claimer.call("connectors");
await claimer.close();
check("claiming the assistant agent by name without its key -> acts as the least-trusted agent (research)", /Acting agent: research/.test(claimed.text), claimed.text.slice(0, 300));

console.log("--- one consent dialog for every new connector");
const A = await browser("alice", ta);
let r = await alice.call("search", { query: "e" });
const listed = await approveConsent(A);
check(`consent dialog lists all ${APPS} connectors`, listed === APPS, `listed ${listed}`);

console.log("--- KMS: vault key and signing key held in HashiCorp Vault (Transit)");
const dek = existsSync("/out/vault6.json.dek") ? JSON.parse(readFileSync("/out/vault6.json.dek", "utf8")) : {};
check("the vault's data key is stored only wrapped by the KMS (envelope encryption)", /^vault:v1:/.test(dek.wrapped ?? "") && dek.kms === "vault-transit:broker-vault", JSON.stringify(dek));
let jwks = await (await fetch(`${BROKER}/.well-known/jwks.json`)).json();
check("broker JWKS publishes the KMS signing key (ES256, public part only)", jwks.keys.some((k) => k.kid === "broker-signer-v1" && k.alg === "ES256" && !k.d), JSON.stringify(jwks));
// Rotate the signing key in the KMS now; the broker must keep working through it (checked at the end).
await vault("POST", "transit/keys/broker-signer/rotate");
const rotatedAt = Date.now();

console.log("--- agent identity: actor tokens, per-agent policy, the intersection of person and agent");
r = await alice.call("search", { query: "e", sources: ["ping-actor"] });
check("assistant agent: exchange with an actor token -> token says alice via act=assistant", /as alice; act=assistant; gty=token-exchange/.test(titles(r, "ping-actor")), r.text);
check("assistant (cleared for restricted) + alice (entitled) -> restricted record listed", /Restricted/.test(titles(r, "ping-actor")), titles(r, "ping-actor"));
r = await aliceResearch.call("search", { query: "e", sources: ["ping-actor"] });
check("research agent for the same person -> act=research and the restricted record is gone (intersection)", /act=research/.test(titles(r, "ping-actor")) && !/Restricted/.test(titles(r, "ping-actor")) && hitsOf(r, "ping-actor").length === 1, r.text);
r = await bob.call("search", { query: "e", sources: ["ping-actor"] });
await sleep(100);
check("bob via the assistant -> his own entitlements only", /as bob; act=assistant/.test(titles(r, "ping-actor")) && !/Restricted/.test(titles(r, "ping-actor")) || probs(r)["ping-actor"]?.kind === "consent_required", r.text);
r = await aliceResearch.call("search", { query: "e", sources: ["ping-scoped", "old-oauth"] });
check("research agent asks for apps outside its allowlist -> refused by the broker, naming the agent",
  ["ping-scoped", "old-oauth"].every((a) => probs(r)[a]?.kind === "denied" && /Research agent/.test(probs(r)[a]?.message)), r.text);
let f = await alice.call("fetch", { source: "ping-actor", id: "AGENT-2" });
check("restricted record needs scope agent.restricted -> broker re-exchanged with it, record read", /Detail of Restricted: incident review for alice .*act=assistant.*agent\.restricted/.test(f.text), f.text);
f = await aliceResearch.call("fetch", { source: "ping-actor", id: "AGENT-2" });
check("same record via the research agent -> Ping won't grant that scope to this agent; said plainly", f.isError && /won't grant .*research/i.test(f.text), f.text);
const conn = await aliceResearch.call("connectors");
check("connectors tool shows the acting agent and what it may not use", /Acting agent: research/.test(conn.text) && /not allowed for this agent/.test(conn.text), conn.text.slice(0, 600));

console.log("--- authorization code + PKCE: sign in once, then more scope when the API asks for it");
r = await alice.call("search", { query: "e", sources: ["ping-scoped"] });
check("ping-scoped not connected -> connect link", probs(r)["ping-scoped"]?.kind === "connect_required", r.text);
let popup = await clickConnect(A, "ping-scoped");
let s = await pingSignIn(popup, "alice");
check("Connect -> Ping sign-in (PAR, PKCE, private_key_jwt signed in the KMS) -> connected", /is connected/.test(s.body), JSON.stringify(s));
r = await alice.call("search", { query: "e", sources: ["ping-scoped"] });
check("ping-scoped: alice's data with scope agent.read only", /as alice; act=none; gty=code; bound=dpop; scope=agent.read\]/.test(titles(r, "ping-scoped")), r.text);
f = await alice.call("fetch", { source: "ping-scoped", id: "AGENT-2" });
const scopeLink = linkIn(f.text, "oauth/start");
check("restricted record -> 'needs more permission (agent.restricted)' with a link", f.isError && /more permission/.test(f.text) && /agent\.restricted/.test(f.text) && !!scopeLink, f.text);
popup = await A.ctx.newPage();
await popup.goto(scopeLink);
s = await pingSignIn(popup, "alice");
check("the link asks Ping for the wider scope (consent) and reconnects without a password", /is connected/.test(s.body) && !s.seen.includes("password"), JSON.stringify(s));
f = await alice.call("fetch", { source: "ping-scoped", id: "AGENT-2" });
check("restricted record now readable with the granted scope", /Detail of Restricted: incident review for alice/.test(f.text) && /agent\.restricted/.test(f.text), f.text);

console.log("--- public client (no secret): PKCE + DPoP");
r = await alice.call("search", { query: "fleet", sources: ["ping-public"] });
popup = await clickConnect(A, "ping-public");
s = await pingSignIn(popup, "alice");
r = await alice.call("search", { query: "fleet", sources: ["ping-public"] });
check("public client connected; tokens DPoP-bound", /is connected/.test(s.body) && /as alice;.*bound=dpop/.test(titles(r, "ping-public")), `${JSON.stringify(s)} ${r.text}`);

console.log("--- device code flow (RFC 8628): no redirect back to the broker needed");
r = await alice.call("search", { query: "fleet", sources: ["ping-device"] });
popup = await clickConnect(A, "ping-device");
await popup.locator("#code").waitFor({ timeout: 8000 }).catch(() => {});
const code = await popup.locator("#code").innerText().catch(() => "");
const [devTab] = await Promise.all([A.ctx.waitForEvent("page", { timeout: 10000 }), popup.click("#open")]);
s = await pingSignIn(devTab, "alice");
await popup.locator("#state").filter({ hasText: /is connected/ }).waitFor({ timeout: 20000 }).catch(() => {});
const state = await popup.locator("#state").innerText().catch(() => "");
check("broker page shows a user code; Ping's device page confirms it; broker page turns connected", /\d{4}/.test(code) && s.seen.includes("device-confirm") && /is connected/.test(state), `${code} ${JSON.stringify(s)} ${state}`);
r = await alice.call("search", { query: "fleet", sources: ["ping-device"] });
check("ping-device: data as alice, gty=device", /as alice;.*gty=device/.test(titles(r, "ping-device")), r.text);

console.log("--- CIBA: the sign-in is pushed to the person's phone");
let pending = alice.call("search", { query: "fleet", sources: ["ping-ciba"] });
let push = await phoneWait("alice", /Connect Agent API/);
check("Ping pushed a request to alice's phone naming the app", !!push, JSON.stringify(push));
const bobSees = await (await fetch(`${PING}/mobile/pending`, { headers: phoneAuth("bob") })).json();
check("bob's phone doesn't see alice's request", !bobSees.requests.some((x) => x.id === push?.id));
if (push) await phoneAnswer("alice", push.id, "approve");
r = await pending;
check("approved on the phone -> connected and answered in the same call (gty=ciba)", /as alice;.*gty=ciba/.test(titles(r, "ping-ciba")), r.text);

console.log("--- per-request approval in LibreChat, behind a PingAccess-style gateway");
pending = alice.call("search", { query: "depot", sources: ["pa-ledger"] });
const dlg = A.page.locator("#mcp-broker-ui #approve .card");
await dlg.waitFor({ timeout: 10000 }).catch(() => {});
const dlgText = await dlg.innerText().catch(() => "");
check("approval dialog in alice's tab says which agent wants to do what, with a code", /LibreChat assistant wants to search for "depot"/.test(dlgText) && /Code \d{4}/.test(dlgText) && /Depot ledger/.test(dlgText), dlgText);
await A.page.screenshot({ path: "/out/stage6-approval.png" });
await dlg.locator("button.primary").click().catch(() => {});
r = await pending;
check("approved -> gateway validated the Ping token, injected alice (the forged X-PA-User: bob was stripped)", /as alice; header-user=alice; act=assistant/.test(titles(r, "pa-ledger")) && hitsOf(r, "pa-ledger").length === 2, r.text);
pending = alice.call("search", { query: "depot", sources: ["pa-ledger"] });
await dlg.waitFor({ timeout: 10000 }).catch(() => {});
await dlg.locator("button.deny").click().catch(() => {});
r = await pending;
check("denied -> no call made, 'you declined this request'", probs(r)["pa-ledger"]?.kind === "denied" && /declined this request/.test(r.text) && !hitsOf(r, "pa-ledger").length, r.text);

console.log("--- PKI: revoked server certificate (CRL), checked by the broker");
r = await alice.call("search", { query: "e", sources: ["revoked-app"] });
check("app whose server certificate is on the CRL -> broker refuses to connect, says why", probs(r)["revoked-app"]?.kind === "unreachable" && /revoked/.test(probs(r)["revoked-app"]?.message), r.text);

console.log("--- the very worst OAuth: a 2012-era server (no discovery, no OIDC, plain PKCE, form-encoded answers)");
r = await alice.call("search", { query: "warehouse", sources: ["old-oauth", "old-ropc", "chained-app"] });
popup = await clickConnect(A, "old-oauth");
await popup.fill("#username", "alice"); await popup.fill("#password", PW.alice);
await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click("#signin")]);
await popup.waitForLoadState("domcontentloaded").catch(() => {});
let body = await popup.locator("body").innerText().catch(() => "");
check("old portal sign-in -> connected (identity from its /api/user, since there's no ID token)", /is connected/.test(body), body);
const oldAt = Date.now();
r = await alice.call("search", { query: "warehouse", sources: ["old-oauth"] });
check("old-oauth: alice's data", /\[oldauth as alice\]/.test(titles(r, "old-oauth")) && hitsOf(r, "old-oauth").length === 2, r.text);
// Someone else's link, signed in as alice: the identity API says alice, so it's refused.
const Bb = await browser("bob", tb);
r = await bob.call("search", { query: "warehouse", sources: ["old-oauth", "ping-actor"] });
await approveConsent(Bb); // bob agrees to both; ping-actor is first used (fresh exchange) after the KMS rotation
await Bb.ctx.close();
r = await bob.call("search", { query: "warehouse", sources: ["old-oauth"] });
const bobOld = linkIn(r.text, "oauth/start");
const pB = await A.ctx.newPage();
await pB.goto(bobOld ?? "about:blank");
await pB.fill("#username", "alice").catch(() => {}); await pB.fill("#password", PW.alice).catch(() => {});
await Promise.all([pB.waitForNavigation().catch(() => {}), pB.click("#signin").catch(() => {})]);
body = await pB.locator("body").innerText().catch(() => "");
check("bob's link signed in as alice at the old portal -> 'different account', nothing stored", /different account/.test(body), body.slice(0, 300) + (bobOld ? "" : " (no link) " + r.text));
await pB.close();
// Password grant: typed once on the broker's page, exchanged for tokens, never stored.
const ropc = await A.page.locator('#mcp-broker-ui .toast button[data-app="old-ropc"]').count() ? await clickConnect(A, "old-ropc") : null;
if (ropc) { await ropc.fill("#username", "alice"); await ropc.fill("#password", PW.alice); await Promise.all([ropc.waitForNavigation().catch(() => {}), ropc.click("#save")]); }
body = ropc ? await ropc.locator("body").innerText().catch(() => "") : "";
r = await alice.call("search", { query: "warehouse", sources: ["old-ropc"] });
check("password grant: connected, alice's data", /is connected/.test(body) && /\[oldauth as alice\]/.test(titles(r, "old-ropc")), `${body} ${r.text}`);
const v6 = existsSync("/out/vault6.json") ? readFileSync("/out/vault6.json", "utf8") : "";
check("vault holds no password or token in the clear (password grant kept only the tokens, sealed)", v6.length > 100 && !/NOT-SECRET|alice-legacy|access_token|eyJ[\w-]{8,}\.[\w-]{8,}\./.test(v6));

console.log("--- two proxies in a row");
popup = await clickConnect(A, "chained-app");
await popup.fill("#username", "alice"); await popup.fill("#password", PW.alice);
await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click("#save")]);
r = await alice.call("search", { query: "warehouse", sources: ["chained-app"] });
check("app only the second proxy can reach: broker -> proxy-a (auth) -> proxy-b (auth) -> app", /\[chained as alice\]/.test(titles(r, "chained-app")), r.text);

console.log("--- SPIFFE workload identity: X.509-SVID from the issuing CA, rotated on disk");
r = await alice.call("search", { query: "fleet", sources: ["ping-svid"] });
popup = await clickConnect(A, "ping-svid");
s = await pingSignIn(popup, "alice");
r = await alice.call("search", { query: "fleet", sources: ["ping-svid"] });
const thumb1 = /bound=mtls:(\w+)/.exec(titles(r, "ping-svid"))?.[1];
check("tls_client_auth by SPIFFE ID (URI SAN), chain sent with the intermediate, token bound to the SVID", /is connected/.test(s.body) && /as alice/.test(titles(r, "ping-svid")) && !!thumb1, `${JSON.stringify(s)} ${r.text}`);
copyFileSync("/certs/broker-svid-2.chain.crt", "/out/svid/svid.pem"); copyFileSync("/certs/broker-svid-2.key", "/out/svid/svid.key");
await sleep(1500);
r = await alice.call("search", { query: "fleet", sources: ["ping-svid"] });
const thumb2 = /bound=mtls:(\w+)/.exec(titles(r, "ping-svid"))?.[1];
check("SVID rotated -> new certificate picked up without restart, token re-bound to it, no prompt", !!thumb2 && thumb2 !== thumb1 && !probs(r)["ping-svid"], `${thumb1} -> ${thumb2} ${r.text}`);

console.log("--- legacy token expiry: 15 s opaque tokens, non-rotating refresh");
await sleep(Math.max(0, 16500 - (Date.now() - oldAt)));
r = await alice.call("search", { query: "warehouse", sources: ["old-oauth"] });
check("old-oauth after its token expired: refreshed (form-encoded answer repaired), data again", /\[oldauth as alice\]/.test(titles(r, "old-oauth")), r.text);

console.log("--- TLS-terminating proxy: the person's certificate, chain + OCSP checked at the gateway");
const C = await browser("carol", tc);
r = await carol.call("search", { query: "depot", sources: ["tls-ledger"] });
await approveConsent(C);
r = await carol.call("search", { query: "depot", sources: ["tls-ledger"] });
check("carol (issuing-CA certificate, OCSP good) -> gateway passed her cert on, app saw carol", /as carol; issuer=SIMULATED Issuing CA 1/.test(titles(r, "tls-ledger")) && hitsOf(r, "tls-ledger").length === 2, r.text);
await C.ctx.close();
const D = await browser("dave", td);
r = await dave.call("search", { query: "depot", sources: ["tls-ledger"] });
await approveConsent(D);
r = await dave.call("search", { query: "depot", sources: ["tls-ledger"] });
check("dave (certificate revoked, OCSP says so) -> refused, and told his certificate was revoked", probs(r)["tls-ledger"]?.kind === "denied" && /revoked/.test(probs(r)["tls-ledger"]?.message), r.text);
await D.ctx.close();

console.log("--- JWKS rotation at the IdP: Keycloak switches to a new ES256 key");
const adminTok = (await (await fetch(`${KCA}/realms/master/protocol/openid-connect/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "grant_type=password&client_id=admin-cli&username=admin&password=admin-lab" })).json()).access_token;
const realm = await (await fetch(`${KCA}/admin/realms/lab`, { headers: { authorization: `Bearer ${adminTok}` } })).json();
await fetch(`${KCA}/admin/realms/lab/components`, { method: "POST", headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
  body: JSON.stringify({ name: "ec-rotated", providerId: "ecdsa-generated", providerType: "org.keycloak.keys.KeyProvider", parentId: realm.id, config: { priority: ["500"], ecdsaEllipticCurveKey: ["P-256"], active: ["true"], enabled: ["true"] } }) });
await fetch(`${KCA}/admin/realms/lab`, { method: "PUT", headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" }, body: JSON.stringify({ ...realm, defaultSignatureAlgorithm: "ES256" }) });
await sleep(6000); // past the broker's (and Ping's) JWKS cooldown
const ta2 = await token("alice");
const h2 = jwtHeader(ta2);
const alice2 = await mcp(ta2);
r = await alice2.call("search", { query: "e", sources: ["ping-actor"] });
check("new Keycloak token is ES256 with a new kid -> broker fetched the new key and accepted it", h2.alg === "ES256" && h2.kid !== jwtHeader(ta).kid && /as alice/.test(titles(r, "ping-actor")), `${JSON.stringify(h2)} ${r.text}`);

console.log("--- per-request approval on the phone (CIBA) when LibreChat isn't open");
await A.ctx.close();
await sleep(500);
pending = alice.call("search", { query: "depot", sources: ["pa-ledger"] });
push = await phoneWait("alice", /wants to search for "depot" in Depot ledger/);
check("browser closed -> approval pushed to alice's phone, with the agent, the action and a code", !!push && /^\d{4}: LibreChat assistant wants to search for "depot" in Depot ledger/.test(push.binding), JSON.stringify(push));
if (push) await phoneAnswer("alice", push.id, "approve");
r = await pending;
check("approved on the phone -> data", /as alice; header-user=alice/.test(titles(r, "pa-ledger")), r.text);
pending = alice.call("search", { query: "depot", sources: ["pa-ledger"] });
push = await phoneWait("alice", /Depot ledger/);
if (push) await phoneAnswer("alice", push.id, "deny");
r = await pending;
check("declined on the phone -> no call made, said plainly", probs(r)["pa-ledger"]?.kind === "denied" && /declined this request .* on your phone/.test(r.text), r.text);

console.log("--- KMS key rotation: the broker pre-publishes the new key, then signs with it");
jwks = await (await fetch(`${BROKER}/.well-known/jwks.json`)).json();
check("broker JWKS publishes both key versions after the rotation", ["broker-signer-v1", "broker-signer-v2"].every((k) => jwks.keys.some((x) => x.kid === k)), JSON.stringify(jwks.keys.map((k) => k.kid)));
await sleep(Math.max(0, 80000 - (Date.now() - rotatedAt)));
r = await bob.call("search", { query: "e", sources: ["ping-actor"] });
const kids = await (await fetch("https://api.internal.test:9443/debug/kids")).json();
check("after the publish lead time: client assertion and actor token signed with the new KMS key, Ping accepted both",
  /as bob; act=assistant/.test(titles(r, "ping-actor")) && kids["broker-agent"]?.assertion === "broker-signer-v2" && kids["broker-agent"]?.actor === "broker-signer-v2", `${JSON.stringify(kids)} ${r.text}`);

for (const x of [alice, bob, carol, dave, aliceResearch, alice2]) await x.close().catch(() => {});
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
