// Stage 2: real LibreChat -> broker (MCP over HTTPS) -> simulated Confluence + mTLS apps via the user's own Chromium.
import { signIn, api, PAT, sleep } from "./lib2.mjs";
const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `\n      ${String(detail).replace(/\n/g, "\n      ")}` : ""}`); };
const applog = async (reset) => (await fetch(`http://pkiapps.internal.test:8081/${reset ? "__reset" : ""}`)).json();

async function prepare(user, { pat = true } = {}) {
  const s = await signIn(user);
  if (pat) await api(s.state.token, "/api/user/plugins", { method: "POST", body: JSON.stringify({ pluginKey: "mcp_identity-broker", action: "install", auth: { CONFLUENCE_PAT: PAT[user] } }) });
  const { page } = s;
  await page.getByRole("button", { name: "Select a model" }).click(); await sleep(600);
  await page.getByText("SimLLM", { exact: true }).first().click(); await sleep(600);
  await page.getByText("sim-llm", { exact: true }).first().click(); await sleep(800);
  await page.getByRole("button", { name: "MCP Servers" }).click(); await sleep(600);
  await page.getByText("identity-broker").first().click(); await sleep(600);
  await page.keyboard.press("Escape"); await sleep(300);
  return s;
}
let n = 0;
async function ask(s, text, shot) {
  const { page } = s;
  await page.goto("https://chat.lab.test/c/new"); await sleep(1500);
  // model + MCP selection persist per user; relay agent must be re-injected only after full reloads
  if (!(await page.evaluate(() => !!window.__BROKER_WS__))) {
    await page.evaluate(([ws, tok]) => { window.__BROKER_WS__ = ws; window.__LIBRECHAT_TOKEN__ = tok; }, ["wss://broker.lab.test/relay", s.state.token]);
    await page.addScriptTag({ content: (await import("node:fs")).readFileSync("/frontend/relay-agent.js", "utf8") }); await sleep(1200);
  }
  const box = page.locator("textarea").first(); await box.click(); await box.fill(text); await page.keyboard.press("Enter");
  const marker = page.getByText(/TOOL RESULT >>>|NO MCP TOOLS OFFERED|sim-llm:/).last();
  let out = "";
  try { await marker.waitFor({ timeout: 45000 }); await sleep(1500); out = await page.locator("main").innerText(); } catch (e) { out = "TIMEOUT: " + (await page.locator("main").innerText()).slice(0, 600); }
  await page.screenshot({ path: `/out/${shot ?? "s2-" + ++n}.png` });
  return out;
}

const A = await prepare("alice");
check("LibreChat issued a session JWT and the broker's /relay accepted it (wss, via relay-agent.js in the LibreChat page)", A.state.ws.length === 1 && A.state.ws[0].startsWith("open wss://broker.lab.test/relay"), A.state.ws.join(" "));
await A.page.screenshot({ path: "/out/s2-setup.png" });

await applog(true);
let out = await ask(A, "search: roadmap", "s2-alice-search");
check("alice, in LibreChat chat: model called MCP search and got Confluence + PKI results",
  /TOOL RESULT >>>/.test(out) && /\[confluence\] Quarterly Budget Review/.test(out) && /\[records-portal\] Restricted: roadmap risk register/.test(out) && /\[claims-app\] Claim 77/.test(out), out.slice(out.indexOf("TOOL RESULT")).slice(0, 900));
let log = (await applog()).filter((l) => l.method === "GET" && l.host === "records.internal.test");
check("mTLS app saw CN=alice from origin https://chat.lab.test (real LibreChat tab)", log.length > 0 && log.every((l) => l.cn === "alice" && l.origin === "https://chat.lab.test"), JSON.stringify(log));

out = await ask(A, "fetch: records-portal REC-2002", "s2-alice-fetch");
check("alice: fetch of restricted record through LibreChat returns its content", /TOOL RESULT >>>/.test(out) && /risk register/.test(out) && /Full text of/.test(out), out.slice(out.indexOf("TOOL RESULT")).slice(0, 400));
out = await ask(A, "fetch: confluence 98305", "s2-alice-confluence");
check("alice: Confluence page fetch through LibreChat (per-user PAT from customUserVars)", /Confidential: quarterly budget figures/.test(out), out.slice(out.indexOf("TOOL RESULT")).slice(0, 300));

const B = await prepare("bob");
await applog(true);
out = await ask(B, "search: roadmap", "s2-bob-search");
check("bob, same LibreChat: sees only what bob may see (no HR page, no restricted record)",
  /\[confluence\] Platform Roadmap 2027/.test(out) && !/Quarterly Budget Review/.test(out) && /REC-1001/.test(out) && !/REC-2002/.test(out), out.slice(out.indexOf("TOOL RESULT")).slice(0, 700));
log = (await applog()).filter((l) => l.method === "GET");
check("bob's calls were made by bob's browser (CN=bob only)", log.length > 0 && log.every((l) => l.cn === "bob"), [...new Set(log.map((l) => l.cn))].join());
out = await ask(B, "fetch: records-portal REC-2002", "s2-bob-denied");
check("bob: restricted fetch is refused by the app as bob (403 surfaced in chat)", /denied the request as you \(403\)/.test(out), out.slice(-400));

// close alice's tab: her PKI sources should drop out, not be served by anyone else
await A.ctx.close(); await sleep(1500);
console.log("INFO  console errors alice:", JSON.stringify(A.state.console.slice(0, 5)), "bob:", JSON.stringify(B.state.console.slice(0, 5)));
await B.ctx.close();
const failed = results.filter((x) => !x.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`); if (failed.length) console.log("FAILED:\n - " + failed.map((f) => f.name).join("\n - "));
