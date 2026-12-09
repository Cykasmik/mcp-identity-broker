// Stage 3: Keycloak OIDC SSO (X.509 cert login) -> real LibreChat -> broker -> simulated Confluence, mTLS apps, CM9.
import { signIn, api, PAT, sleep } from "./lib2.mjs";
import { readFileSync } from "node:fs";
const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `\n      ${String(detail).replace(/\n/g, "\n      ")}` : ""}`); };
const applog = async (reset) => (await fetch(`http://pkiapps.internal.test:8081/${reset ? "__reset" : ""}`)).json();
const claims = (t) => JSON.parse(Buffer.from(t.split(".")[1], "base64url").toString());
const header = (t) => JSON.parse(Buffer.from(t.split(".")[0], "base64url").toString());

// LibreChat API calls made from inside the signed-in page, so they carry the same cookies + token as the app.
const papi = (s, path, opt = {}) => s.page.evaluate(async ([path, opt, tok]) => {
  const r = await fetch(path, { ...opt, credentials: "include", headers: { "content-type": "application/json", authorization: `Bearer ${tok}` } });
  const t = await r.text(); try { return { status: r.status, b: JSON.parse(t) }; } catch { return { status: r.status, b: t.slice(0, 300) }; }
}, [path, opt, s.state.token]);
async function pickModelAndMcp(s, user) {
  const set = await papi(s, "/api/user/plugins", { method: "POST", body: JSON.stringify({ pluginKey: "mcp_identity-broker", action: "install", auth: { CONFLUENCE_PAT: PAT[user] } }) });
  if (set.status !== 200) console.log(`INFO  saving ${user}'s Confluence PAT in LibreChat -> ${set.status} ${JSON.stringify(set.b).slice(0, 150)}`);
  const { page } = s;
  await page.getByRole("button", { name: "Select a model" }).click(); await sleep(600);
  await page.getByText("SimLLM", { exact: true }).first().click(); await sleep(600);
  await page.getByText("sim-llm", { exact: true }).first().click(); await sleep(800);
  await page.getByRole("button", { name: "MCP Servers" }).click(); await sleep(600);
  await page.getByText("identity-broker").first().click(); await sleep(600);
  await page.keyboard.press("Escape"); await sleep(300);
}
async function ask(s, text, shot) {
  const { page } = s;
  await page.goto("https://chat.lab.test/c/new"); await sleep(1500);
  if (!(await page.evaluate(() => !!window.__BROKER_WS__))) {
    await page.evaluate((ws) => { window.__BROKER_WS__ = ws; }, "wss://broker.lab.test/relay");
    await page.addScriptTag({ content: readFileSync("/frontend/relay-agent.js", "utf8") }); await sleep(1200);
  }
  const box = page.locator("textarea").first(); await box.click(); await box.fill(text); await page.keyboard.press("Enter");
  let out = "";
  try { await page.getByText(/TOOL RESULT >>>|NO MCP TOOLS OFFERED|sim-llm:/).last().waitFor({ timeout: 45000 }); await sleep(1500); out = await page.locator("main").innerText(); } catch { out = "TIMEOUT: " + (await page.locator("main").innerText()).slice(0, 600); }
  await page.screenshot({ path: `/out/${shot}.png` });
  return out.slice(Math.max(0, out.indexOf("TOOL RESULT")));
}
const REUSE = process.env.EXPECT_REUSE === "1";
/** The broker's consent dialog, shown in the LibreChat page itself. Returns how many connectors it listed. */
async function approve(s) {
  const card = s.page.locator("#mcp-broker-ui .card");
  try { await card.waitFor({ timeout: 8000 }); } catch { return 0; }
  const n = await s.page.locator("#mcp-broker-ui li").count();
  await s.page.screenshot({ path: `/out/s3-consent-${Date.now()}.png` });
  await s.page.locator("#mcp-broker-ui button.primary").click(); await sleep(800);
  return n;
}

const A = await signIn("alice", { oidc: true });
if (A.state.failed) { check("alice signs in via Keycloak with her certificate", false, A.state.failed + "\nnav: " + A.state.nav.join(" -> ")); process.exit(0); }
const viaKc = A.state.nav.some((u) => u.startsWith("https://sso.internal.test:8443/realms/lab/"));
check("alice: LibreChat login went through Keycloak OIDC and completed with only her client certificate (no password typed)", viaKc && !!A.state.token, A.state.nav.filter((u, i, a) => a.indexOf(u) === i).join("\n"));
const me = await papi(A, "/api/user");
check("LibreChat account was provisioned from the Keycloak identity (provider=openid)", me.b?.provider === "openid" && me.b?.email === "alice@lab.test", JSON.stringify({ status: me.status, provider: me.b?.provider, email: me.b?.email, username: me.b?.username, id: me.b?.id ?? me.b?._id }));
const h = header(A.state.token), c = claims(A.state.token);
console.log(`INFO  session token handed to the SPA: alg=${h.alg} iss=${c.iss ?? "(none: LibreChat-issued)"} id=${c.id ?? "-"} sub=${c.sub ?? "-"}`);
check(REUSE ? "broker /relay accepts the token when LibreChat reuses Keycloak tokens (OPENID_REUSE_TOKENS=true)" : "broker /relay accepts the LibreChat session token of an SSO user",
  A.state.ws.length === 1 && A.state.ws[0].startsWith("open"), A.state.ws.slice(0, 4).join(" "));
if (REUSE) { await A.ctx.close(); done(); }

await pickModelAndMcp(A, "alice");
await applog(true);
let out = await ask(A, "search: roadmap", "s3-alice-consent");
check("alice: first search touches nothing and asks for approval", /consent_required/.test(out) && !/REC-2002/.test(out), out.slice(0, 500));
check("alice: approval dialog appeared inside LibreChat listing the connectors", (await approve(A)) >= 6);
out = await ask(A, "search: roadmap", "s3-alice-search");
check("alice (SSO): search returns Confluence + cert-gated records as her", /Quarterly Budget Review/.test(out) && /REC-2002/.test(out) && /Claim 77/.test(out), out.slice(0, 1100));
let log = (await applog()).filter((l) => l.method === "GET" && l.host === "records.internal.test");
check("X-User-Id sent by LibreChat matched the relay identity; app saw CN=alice", log.length > 0 && log.every((l) => l.cn === "alice"), JSON.stringify(log.map((l) => l.cn)));
const cmLog = (await applog()).filter((l) => l.host === "cm9.internal.test" && l.method === "GET");
check("CM9 (simulated ServiceAPI): request reached it with alice's cert", cmLog.length > 0 && cmLog[0].cn === "alice", JSON.stringify(cmLog[0] ?? null));
check("CM9: its records appear in search results", /\[content-manager\] Roadmap - steering committee minutes/.test(out), out.slice(0, 1100));
out = await ask(A, "fetch: content-manager 9000000102", "s3-alice-cm9-fetch");
check("CM9: fetch by Uri returns the record JSON to the model", /restricted board paper/.test(out), out.slice(0, 500));

const B = await signIn("bob", { oidc: true });
check("bob signs in via Keycloak with his own certificate", !B.state.failed && !!B.state.token, B.state.failed ?? "");
await pickModelAndMcp(B, "bob");
await applog(true);
await ask(B, "search: roadmap", "s3-bob-consent");
await approve(B);
out = await ask(B, "search: roadmap", "s3-bob-search");
check("bob (SSO): only his entitlements", /Platform Roadmap 2027/.test(out) && !/Quarterly Budget Review/.test(out) && !/REC-2002/.test(out), out.slice(0, 600));
out = await ask(B, "fetch: content-manager 9000000102", "s3-bob-cm9-denied");
check("CM9: bob is refused alice-only record", /content-manager \((not_found|denied)\)/.test(out), out.slice(0, 300));
await A.ctx.close(); await B.ctx.close();
done();
function done() { const failed = results.filter((x) => !x.ok); console.log(`\n${results.length - failed.length}/${results.length} passed`); if (failed.length) console.log("FAILED:\n - " + failed.map((f) => f.name).join("\n - ")); process.exit(0); }
