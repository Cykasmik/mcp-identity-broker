// Stage 5: every sign-in method, end to end, live. Real Keycloak tokens, the real broker over MCP,
// real Chromium. From a strict OAuth 2.1 server (SIMULATED PingFederate: PAR, DPoP,
// private_key_jwt, mTLS, step-up to a passkey) through token exchange, down to Basic auth through a proxy.
import { chromium } from "playwright";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createHmac } from "node:crypto";
import { execSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

const KC = "https://sso.internal.test:8443/realms/lab";
const BROKER = "https://broker.lab.test/mcp";
const PAGE = "https://page.lab.test/";
const PW = { alice: "alice-legacy-pw-NOT-SECRET", bob: "bob-legacy-pw-NOT-SECRET" };
const PING_PW = { alice: "alice-ping-password", bob: "bob-ping-password" };
const TOTP_SEED = { alice: "alice-totp-seed-NOT-SECRET" };
const APPS = 17;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sh = (c, env) => execSync(c, { stdio: "pipe", env: { ...process.env, ...env } }).toString();

let pass = 0, fail = 0;
function check(name, ok, detail = "") {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? `\n     ${String(detail).slice(0, 700)}` : ""}`);
}
function totp(seed, t = Date.now()) {
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = createHmac("sha1", Buffer.from(seed)).update(ctr).digest();
  const o = h[h.length - 1] & 0xf;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function token(user) {
  const r = await fetch(`${KC}/protocol/openid-connect/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "password", client_id: "broker-tests", username: user, password: `${user}-lab-password`, scope: "openid email profile" }) });
  const j = await r.json();
  if (!j.access_token) throw new Error(`no token for ${user}: ${JSON.stringify(j)}`);
  return j.access_token;
}
async function mcp(tok) {
  const client = new Client({ name: "stage5", version: "1" });
  await client.connect(new StreamableHTTPClientTransport(new URL(BROKER), { requestInit: { headers: { authorization: `Bearer ${tok}` } } }));
  return {
    call: async (name, args = {}) => { const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 180000 }); return { ...r, text: r.content.map((c) => c.text).join("\n") }; },
    close: () => client.close(),
  };
}
const probs = (r) => Object.fromEntries((r.structuredContent?.problems ?? []).map((p) => [p.source, p]));
const hitsOf = (r, src) => (r.structuredContent?.hits ?? []).filter((h) => h.source === src);
const titles = (r, src) => hitsOf(r, src).map((h) => h.title).join(" | ");
const linkIn = (text, kind) => (new RegExp(`https://broker\\.lab\\.test/${kind}/[\\w-]+`).exec(text) ?? [])[0];

async function browser(user, tok, { extension, tag = "" } = {}) {
  const home = `/homes/${user}`, db = `sql:${home}/.pki/nssdb`;
  if (!existsSync(`${home}/.pki/nssdb`)) {
    mkdirSync(`${home}/.pki/nssdb`, { recursive: true });
    sh(`certutil -N -d ${db} --empty-password`);
    sh(`certutil -A -d ${db} -n sim-root -t "C,," -i /certs/ca.crt`);
    sh(`pk12util -i /certs/${user}.p12 -d ${db} -W test`);
  }
  const dir = `${home}/profile5-${extension ? "ext" : "page"}${tag}`;
  const args = ["--no-sandbox"];
  if (extension) args.push(`--disable-extensions-except=${extension}`, `--load-extension=${extension}`);
  const ctx = await chromium.launchPersistentContext(dir, { channel: "chromium", headless: true, args, env: { ...process.env, HOME: home }, viewport: { width: 1280, height: 860 } });
  const page = ctx.pages()[0] ?? (await ctx.newPage());
  await page.goto(`${PAGE}?token=${encodeURIComponent(tok)}`);
  for (let i = 0; i < 60; i++) {
    const s = await page.evaluate(() => window.__mcpBrokerAgent?.status()).catch(() => null);
    if (s?.connected && (!extension || s.extension)) break;
    await sleep(250);
  }
  return { ctx, page, status: () => page.evaluate(() => window.__mcpBrokerAgent.status()) };
}

/** Click the agent's Connect/Verify button for an app and return the sign-in window it opens. */
async function clickConnect(B, app) {
  const btn = B.page.locator(`#mcp-broker-ui .toast button[data-app="${app}"]`);
  await btn.waitFor({ timeout: 8000 });
  const [popup] = await Promise.all([B.ctx.waitForEvent("page", { timeout: 10000 }), btn.click()]);
  await popup.waitForLoadState("domcontentloaded").catch(() => {});
  return popup;
}
/** Drive the SIMULATED Ping sign-in pages until the broker says connected (or refuses). */
async function pingSignIn(popup, user, { totpSeed, passkey } = {}) {
  const seen = [];
  for (let i = 0; i < 12; i++) {
    await popup.waitForLoadState("domcontentloaded").catch(() => {});
    const body = await popup.locator("body").innerText({ timeout: 8000 }).catch(() => "");
    if (/is connected|different account|wasn't connected|didn't complete/i.test(body)) { seen.push("done"); return { body, seen }; }
    if (await popup.locator(`#pick-${user}`).count()) { seen.push("picker"); await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click(`#pick-${user}`)]); continue; }
    if (await popup.locator("#signon").count()) {
      seen.push("password");
      await popup.fill("#username", user); await popup.fill("#password", PING_PW[user]);
      await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click("#signon")]); continue;
    }
    if (await popup.locator("#verify").count() && totpSeed) {
      seen.push("totp");
      await popup.fill("#code", totp(totpSeed));
      await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click("#verify")]); continue;
    }
    if (await popup.locator("#passkey").count() && passkey) {
      seen.push("passkey");
      await Promise.all([popup.waitForNavigation({ timeout: 15000 }).catch(() => {}), popup.click("#passkey")]); continue;
    }
    await sleep(500);
  }
  return { body: await popup.locator("body").innerText().catch(() => ""), seen };
}
/** Fill a broker /connect page without a browser (what a person's browser posts). */
async function connectHttp(link, fields) {
  const g = await fetch(link);
  const form = await g.text();
  const r = await fetch(link, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(fields) });
  return { form, done: await r.text(), status: r.status };
}

// ------------------------------------------------------------------------------------------------
const [ta, tb] = [await token("alice"), await token("bob")];
const alice = await mcp(ta), bob = await mcp(tb);

console.log("--- consent for every new connector");
const A = await browser("alice", ta);
let r = await alice.call("search", { query: "fleet" });
await A.page.locator("#mcp-broker-ui .card").waitFor({ timeout: 6000 }).catch(() => {});
const listed = await A.page.locator("#mcp-broker-ui .card li").count();
check(`one consent dialog lists all ${APPS} connectors`, listed === APPS, `listed ${listed}`);
await A.page.locator("#mcp-broker-ui .card button.primary").click();
await sleep(800);
let c = await alice.call("connectors");
check("connectors: all approved, each says how it signs in and its connection state",
  c.structuredContent.apps.length === APPS && c.structuredContent.apps.every((a) => a.consent === "allowed" && a.connection), c.text.slice(0, 900));

console.log("--- no prompt at all: token exchange from the LibreChat sign-in");
r = await alice.call("search", { query: "e", sources: ["ping-obo", "ping-exchange", "kc-exchange"] });
check("Entra-style on-behalf-of at Ping: data as alice, DPoP-bound token", /as alice; acr=pwd; bound=dpop; gty=obo/.test(titles(r, "ping-obo")), r.text);
check("RFC 8693 token exchange at Ping: data as alice, DPoP-bound", /as alice;.*bound=dpop; gty=token-exchange/.test(titles(r, "ping-exchange")), r.text);
check("Keycloak standard token exchange: API with its own audience sees alice", /as alice; azp=broker-te/.test(titles(r, "kc-exchange")), r.text);
check("alice sees the restricted record via exchange (her entitlements, not a service account)", /Restricted/.test(titles(r, "ping-obo")), titles(r, "ping-obo"));

console.log("--- the very best: OAuth 2.1 at Ping (PAR + PKCE + private_key_jwt + DPoP + RFC 8707)");
r = await alice.call("search", { query: "fleet", sources: ["ping-records"] });
const recLink = linkIn(r.text, "oauth/start");
check("not connected yet -> connect_required with a sign-in link in the answer", probs(r)["ping-records"]?.kind === "connect_required" && !!recLink, r.text);
let popup = await clickConnect(A, "ping-records");
let s = await pingSignIn(popup, "alice");
check("Connect button in LibreChat -> Ping sign-on -> connected", /is connected/.test(s.body) && s.seen.includes("password"), JSON.stringify(s));
await sleep(500);
check("the agent's card now shows Connected", (await A.page.locator("#mcp-broker-ui .toast .ok").count()) >= 1);
await A.page.screenshot({ path: "/out/stage5-connect-card.png" });
r = await alice.call("search", { query: "fleet", sources: ["ping-records"] });
check("ping-records: alice's data through a DPoP-bound token", /as alice; acr=pwd; bound=dpop; gty=code/.test(titles(r, "ping-records")) && hitsOf(r, "ping-records").length === 1, r.text);
let f = await alice.call("fetch", { source: "ping-records", id: "RECORDS-1" });
check("ping-records fetch works", /Detail of RECORDS-1 for alice/.test(f.text), f.text);

console.log("--- someone else's link can't connect your account into their identity");
const B = await browser("bob", tb);
r = await bob.call("search", { query: "fleet", sources: ["ping-records", "legacy-basic"] });
await B.page.locator("#mcp-broker-ui .card").waitFor({ timeout: 6000 }).catch(() => {});
await B.page.locator("#mcp-broker-ui .card button.primary").click();
await sleep(600);
r = await bob.call("search", { query: "fleet", sources: ["ping-records"] });
const bobLink = linkIn(r.text, "oauth/start");
const pA = await A.ctx.newPage();
await pA.goto(bobLink);
await pA.waitForLoadState("domcontentloaded");
const mism = await pA.locator("body").innerText().catch(() => "");
check("bob's connect link opened in alice's browser (signed in to Ping as alice) -> refused, nothing stored", /different account/.test(mism), mism.slice(0, 300));
await pA.close();
c = await bob.call("connectors");
check("bob still not connected to ping-records", /not connected/.test(c.structuredContent.apps.find((a) => a.name === "ping-records").connection), c.text);

console.log("--- classic OAuth: no discovery, client secret, account picker, 20 s tokens");
r = await alice.call("search", { query: "fleet", sources: ["ping-classic"] });
popup = await clickConnect(A, "ping-classic");
s = await pingSignIn(popup, "alice");
check("account picker -> password -> connected (no discovery document used)", /is connected/.test(s.body) && s.seen[0] === "picker", JSON.stringify(s));
const classicAt = Date.now();
r = await alice.call("search", { query: "fleet", sources: ["ping-classic"] });
check("ping-classic: plain bearer token, alice's data", /as alice;.*bound=bearer/.test(titles(r, "ping-classic")), r.text);
const iatBefore = /iat=(\d+)/.exec(titles(r, "ping-classic"))?.[1];

console.log("--- workload certificate (tls_client_auth, certificate-bound tokens) + MFA by TOTP");
r = await alice.call("search", { query: "fleet", sources: ["ping-mtls"] });
popup = await clickConnect(A, "ping-mtls");
s = await pingSignIn(popup, "alice", { totpSeed: TOTP_SEED.alice });
check("sign-in asked for password then a TOTP code", /is connected/.test(s.body) && s.seen.includes("totp"), JSON.stringify(s));
r = await alice.call("search", { query: "fleet", sources: ["ping-mtls"] });
check("ping-mtls: token bound to the broker's certificate, acr=mfa", /as alice; acr=mfa; bound=mtls/.test(titles(r, "ping-mtls")), r.text);

console.log("--- step-up to a passkey (RFC 9470)");
r = await alice.call("search", { query: "fleet", sources: ["ping-stepup"] });
popup = await clickConnect(A, "ping-stepup");
s = await pingSignIn(popup, "alice");
check("ping-stepup connected (single sign-on, no prompt)", /is connected/.test(s.body), JSON.stringify(s));
r = await alice.call("search", { query: "fleet", sources: ["ping-stepup"] });
check("API wants a passkey -> step_up_required naming phr, with a link", probs(r)["ping-stepup"]?.kind === "step_up_required" && /phr/.test(r.text) && !!linkIn(r.text, "oauth/start"), r.text);
const verifyBtn = A.page.locator('#mcp-broker-ui .toast button[data-app="ping-stepup"]');
await verifyBtn.waitFor({ timeout: 6000 }).catch(() => {});
check("the agent's card offers Verify", (await verifyBtn.innerText().catch(() => "")) === "Verify");
// A passkey on a virtual authenticator, as a laptop's built-in one would be.
const [pop2] = await Promise.all([A.ctx.waitForEvent("page"), verifyBtn.click()]);
const cdp = await A.ctx.newCDPSession(pop2);
await cdp.send("WebAuthn.enable");
await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
s = await pingSignIn(pop2, "alice", { passkey: true });
check("Ping asked for the password again, then a passkey (created on the authenticator)", /is connected/.test(s.body) && s.seen.includes("passkey"), JSON.stringify(s));
r = await alice.call("search", { query: "fleet", sources: ["ping-stepup"] });
check("ping-stepup now answers: acr=phr", /as alice; acr=phr/.test(titles(r, "ping-stepup")), r.text);

console.log("--- the very worst: the person's own password");
r = await alice.call("search", { query: "warehouse", sources: ["legacy-basic", "legacy-digest", "legacy-form", "legacy-handshake", "legacy-proxied"] });
const P0 = probs(r);
check("password apps not set up -> connect_required with a /connect link, never a password prompt in chat",
  ["legacy-basic", "legacy-digest", "legacy-form", "legacy-handshake", "legacy-proxied"].every((a) => P0[a]?.kind === "connect_required") && !/password:/i.test(r.text), r.text);
popup = await clickConnect(A, "legacy-basic");
await popup.fill("#username", "alice"); await popup.fill("#password", PW.alice);
await Promise.all([popup.waitForNavigation().catch(() => {}), popup.click("#save")]);
check("connect page in the browser saved alice's Basic credentials", /is connected/.test(await popup.locator("body").innerText()));
const links = Object.fromEntries(["legacy-digest", "legacy-form", "legacy-handshake", "legacy-proxied"].map((a) => [a, linkIn(P0[a].message, "connect")]));
const formPage = await connectHttp(links["legacy-digest"], { username: "alice", password: PW.alice });
check("connect page names the person it's for", /alice@lab\.test/.test(formPage.form));
await connectHttp(links["legacy-form"], { username: "alice", password: PW.alice });
const hs = await connectHttp(links["legacy-handshake"], { password: "alice-apikey-NOT-SECRET" });
check("API-key app's connect page asks only for an API key", /API key/.test(hs.form) && !/id="username"/.test(hs.form));
await connectHttp(links["legacy-proxied"], { username: "alice", password: PW.alice });
r = await alice.call("search", { query: "warehouse", sources: ["legacy-basic", "legacy-digest", "legacy-form", "legacy-handshake", "legacy-proxied"] });
check("Basic: alice's data", /\[basic as alice\]/.test(titles(r, "legacy-basic")) && hitsOf(r, "legacy-basic").length === 2, r.text);
check("Digest (MD5, qop=auth): alice's data", /\[digest as alice\]/.test(titles(r, "legacy-digest")), r.text);
check("Java form login (CSRF field, cookie session): alice's data", /\[formlogin as alice\]/.test(titles(r, "legacy-form")), r.text);
check("API-key handshake (session token header): alice's data", /\[handshake as alice\]/.test(titles(r, "legacy-handshake")), r.text);
check("DMZ app through an authenticating forward proxy: alice's data", /\[proxied as alice\]/.test(titles(r, "legacy-proxied")), r.text);
let ok = true, detail = "";
for (let i = 0; i < 4; i++) {
  const x = await alice.call("search", { query: "warehouse", sources: ["legacy-form", "legacy-handshake"] });
  if (hitsOf(x, "legacy-form").length !== 2 || hitsOf(x, "legacy-handshake").length !== 2) { ok = false; detail = x.text; }
}
check("sessions that die after 2-3 uses are renewed silently (4 more searches each)", ok, detail);
f = await alice.call("fetch", { source: "legacy-digest", id: "L-2" });
check("Digest fetch of a restricted item alice may see", /digest detail of Warehouse audit findings/.test(f.text), f.text);
r = await bob.call("search", { query: "warehouse", sources: ["legacy-basic"] });
await connectHttp(linkIn(r.text, "connect"), { username: "bob", password: "wrong-password" });
r = await bob.call("search", { query: "warehouse", sources: ["legacy-basic"] });
check("bob saved a wrong password -> told it wasn't accepted, with a link to fix it", probs(r)["legacy-basic"]?.kind === "connect_required" && /didn't accept/.test(r.text), r.text);
const vault = existsSync("/out/vault.json") ? readFileSync("/out/vault.json", "utf8") : "";
check("vault on disk holds no plaintext password or token", vault.length > 100 && !/NOT-SECRET|alice-legacy|access_token|eyJ[\w-]{8,}\.[\w-]{8,}\./.test(vault), vault.slice(0, 200));

console.log("--- multi-step web apps through the browser (page agent, no extension)");
r = await alice.call("search", { query: "depot", sources: ["sharepoint", "webforms", "xsrf-app", "mfa-app", "spa-app"] });
let P = probs(r);
check("SharePoint-style: form digest fetched, then POST search; key/value cells mapped", hitsOf(r, "sharepoint").length === 2 && /Depot security review/.test(titles(r, "sharepoint")), r.text);
check("ASP.NET WebForms: viewstate + event validation round-tripped", hitsOf(r, "webforms").length === 2, r.text);
check("XSRF-cookie app via the page -> needs the extension (said plainly)", P["xsrf-app"]?.kind === "extension_missing", JSON.stringify(P["xsrf-app"]));
check("MFA sign-in page app via the page -> login_required", P["mfa-app"]?.kind === "login_required", JSON.stringify(P["mfa-app"]));
check("SPA token app via the page -> needs the extension", P["spa-app"]?.kind === "extension_missing", JSON.stringify(P["spa-app"]));
f = await alice.call("fetch", { source: "sharepoint", id: hitsOf(r, "sharepoint")[0]?.id ?? "x" });
check("SharePoint item read (OData verbose, HTML body to text)", /SharePoint body of .* for alice/.test(f.text), f.text);
f = await alice.call("fetch", { source: "webforms", id: hitsOf(r, "webforms")[0]?.id ?? "x" });
check("WebForms record page read", /WebForms record for alice/.test(f.text), f.text);

console.log("--- expiry: 20 s access tokens refresh, Digest nonces go stale");
await sleep(Math.max(0, 23000 - (Date.now() - classicAt)));
r = await alice.call("search", { query: "fleet", sources: ["ping-classic", "legacy-digest"] });
const iatAfter = /iat=(\d+)/.exec(titles(r, "ping-classic"))?.[1];
check("ping-classic after its 20 s token expired: a new token came from the refresh token, no prompt", /as alice/.test(titles(r, "ping-classic")) && iatBefore && iatAfter && iatAfter !== iatBefore, `${iatBefore} -> ${iatAfter} ${r.text}`);
r = await alice.call("search", { query: "warehouse", sources: ["legacy-digest"] });
check("Digest after the nonce went stale: re-challenged and answered", /\[digest as alice\]/.test(titles(r, "legacy-digest")), r.text);

console.log("--- broker browser extension: cookies, an MFA page the person finishes, a single-page app's own token");
await A.ctx.close(); await B.ctx.close();
const E = await browser("alice", ta, { extension: "/out/ext" });
check("page agent detected the extension", !!(await E.status()).extension);
r = await alice.call("search", { query: "depot", sources: ["xsrf-app"] });
check("XSRF app: cookie read by the extension, echoed as X-XSRF-TOKEN", hitsOf(r, "xsrf-app").length === 2, r.text);
// MFA: the extension tries silently, then shows the person the sign-in tab; they type their code.
let pending = alice.call("search", { query: "depot", sources: ["mfa-app"] });
const mfaTab = await E.ctx.waitForEvent("page", { predicate: (p) => /mfasession/.test(p.url()), timeout: 20000 }).catch(() => null);
if (mfaTab) {
  await mfaTab.locator("#code").waitFor({ timeout: 25000 }).catch(() => {});
  await sleep(1500);
  await mfaTab.fill("#code", totp(TOTP_SEED.alice)).catch(() => {});
  await mfaTab.click("#verify").catch(() => {});
}
r = await pending;
check("MFA page app: the person finished in the tab the extension showed, then data came back", hitsOf(r, "mfa-app").length === 2 && /finish signing in/.test(r.text), r.text);
r = await alice.call("search", { query: "depot", sources: ["mfa-app"] });
check("MFA page app again: session cookie now present, no tab needed", hitsOf(r, "mfa-app").length === 2 && !/finish signing in/.test(r.text), r.text);
// SPA: the extension opens the app, which signs in with Ping; the token it sends its API is used.
pending = alice.call("search", { query: "fleet", sources: ["spa-app"] });
const spaTab = await E.ctx.waitForEvent("page", { predicate: (p) => /spa\.internal\.test/.test(p.url()), timeout: 20000 }).catch(() => null);
if (spaTab) {
  await spaTab.waitForURL(/ping\.internal\.test/, { timeout: 15000 }).catch(() => {});
  await spaTab.locator("#signon").waitFor({ timeout: 15000 }).catch(() => {});
  await spaTab.fill("#username", "alice").catch(() => {}); await spaTab.fill("#password", PING_PW.alice).catch(() => {});
  await spaTab.click("#signon").catch(() => {});
}
r = await pending;
check("SPA app: the SPA signed in, its own Bearer token was used for its API (never left the browser)", /\[spa; as alice;.*bound=bearer/.test(titles(r, "spa-app")), r.text);
const t1 = Date.now();
r = await alice.call("search", { query: "fleet", sources: ["spa-app"] });
check("SPA app again: cached token, no tab", hitsOf(r, "spa-app").length === 1 && Date.now() - t1 < 5000, `${Date.now() - t1}ms ${r.text}`);

console.log("--- withdrawing consent ends the connection; with the browser closed, direct methods still work");
await E.page.evaluate(() => window.__mcpBrokerAgent.openConnectors());
const row = E.page.locator("#mcp-broker-ui .card li").filter({ hasText: "Records API (Ping" });
await row.locator("button").click();
await sleep(1000);
c = await alice.call("connectors");
const rec = c.structuredContent.apps.find((a) => a.name === "ping-records");
check("revoked in the Connectors panel -> consent gone and Ping grant revoked", rec.consent === "unknown" && /not connected/.test(rec.connection), JSON.stringify(rec));
await E.ctx.close();
await sleep(500);
const direct = ["ping-classic", "ping-mtls", "ping-obo", "kc-exchange", "legacy-basic", "legacy-handshake", "legacy-proxied"];
r = await alice.call("search", { query: "e", sources: direct });
check("browser closed: OAuth, token exchange and password apps all still answer as alice",
  direct.every((a) => /as alice/.test(titles(r, a))) && Object.keys(probs(r)).length === 0, r.text);
r = await alice.call("search", { query: "fleet", sources: ["sharepoint"] });
check("browser closed: browser-relay app says offline", probs(r).sharepoint?.kind === "offline", r.text);

for (const x of [alice, bob]) await x.close().catch(() => {});
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
