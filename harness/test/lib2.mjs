import { chromium } from "playwright";
import { execSync } from "node:child_process";
import { mkdirSync, readFileSync, existsSync } from "node:fs";
export const CHAT = "https://chat.lab.test";
export const PAT = { alice: "sim-pat-alice-NOT-A-REAL-TOKEN", bob: "sim-pat-bob-NOT-A-REAL-TOKEN" };
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sh = (c) => execSync(c, { stdio: "pipe" }).toString();
export const api = async (token, path, opt = {}) => { const r = await fetch(CHAT + path, { ...opt, headers: { "content-type": "application/json", "user-agent": "Mozilla/5.0 harness", authorization: `Bearer ${token}`, ...(opt.headers || {}) } }); const t = await r.text(); try { return { status: r.status, b: JSON.parse(t) }; } catch { return { status: r.status, b: t.slice(0, 400) }; } };

/** Real Chromium with the user's sim-Entrust cert in its NSS store, signed into real LibreChat, relay-agent.js injected. */
export async function signIn(user, { withCert = true, oidc = false } = {}) {
  const home = `/homes/${user}`, db = `sql:${home}/.pki/nssdb`;
  if (!existsSync(`${home}/.pki/nssdb`)) {
    mkdirSync(`${home}/.pki/nssdb`, { recursive: true });
    sh(`certutil -N -d ${db} --empty-password`);
    sh(`certutil -A -d ${db} -n sim-entrust-root -t "C,," -i /certs/ca.crt`);
    if (withCert) sh(`pk12util -i /certs/${user}.p12 -d ${db} -W test`);
  }
  const ctx = await chromium.launchPersistentContext(`${home}/profile`, { channel: "chromium", headless: true, args: ["--no-sandbox"], env: { ...process.env, HOME: home }, viewport: { width: 1400, height: 900 } });
  const page = ctx.pages()[0] ?? (await ctx.newPage());
  const state = { token: null, ws: [], console: [] };
  state.nav = [];
  page.on("request", (r) => { if (r.isNavigationRequest()) state.nav.push(r.url().replace(/\?.*/, "")); });
  page.on("response", async (r) => { if (/\/api\/auth\/(login|refresh)/.test(r.url())) { try { const b = await r.json(); if (b.token) state.token = b.token; } catch {} } });
  page.on("websocket", (ws) => { state.ws.push("open " + ws.url().replace(/token=.*/, "token=…")); ws.on("close", () => state.ws.push("close")); });
  page.on("console", (m) => { if (m.type() === "error") state.console.push(m.text().slice(0, 300)); });
  await page.goto(`${CHAT}/login`);
  if (oidc) await page.getByText("Sign in with Keycloak SSO").click();
  else {
    await page.fill('input[type="email"], input[name="email"]', `${user}@lab.test`);
    await page.fill('input[type="password"]', "Passw0rd!lab");
    await page.click('button[type="submit"]');
  }
  try { await page.waitForURL(/chat\.lab\.test\/c\//, { timeout: 30000 }); }
  catch (e) { await page.screenshot({ path: `/out/signin-fail-${user}.png` }); state.failed = (await page.locator("body").innerText()).slice(0, 400); return { ctx, page, state }; }
  for (let i = 0; i < 50 && !state.token; i++) await sleep(100);
  // README "Before production" step: serve relay-agent.js from LibreChat and set __BROKER_WS__ + session token.
  await page.evaluate(([ws, tok]) => { window.__BROKER_WS__ = ws; window.__LIBRECHAT_TOKEN__ = tok; }, ["wss://broker.lab.test/relay", state.token]);
  await page.addScriptTag({ content: readFileSync("/frontend/relay-agent.js", "utf8") });
  await sleep(1500);
  return { ctx, page, state };
}
