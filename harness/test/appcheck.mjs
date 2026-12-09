import { chromium } from "playwright";
import { execSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
const home = "/homes/alice", db = `sql:${home}/.pki/nssdb`;
mkdirSync(`${home}/.pki/nssdb`, { recursive: true });
execSync(`certutil -N -d ${db} --empty-password && certutil -A -d ${db} -n ca -t "C,," -i /certs/ca.crt && pk12util -i /certs/alice.p12 -d ${db} -W test`, { stdio: "pipe" });
const ctx = await chromium.launchPersistentContext(`${home}/profile`, { channel: "chromium", headless: true, args: ["--no-sandbox"], env: { ...process.env, HOME: home }, viewport: { width: 1300, height: 1000 } });
const page = ctx.pages()[0];
const html = readFileSync("/appcheck/appcheck.html", "utf8");
const targets = readFileSync("/targets.txt", "utf8");
for (const [label, go] of [["served from LibreChat's address", async () => { await page.goto(process.env.PAGE_ORIGIN || "http://librechat.internal.test:3080/"); await page.setContent(html); }],
                           ["opened as a local file", async () => { await page.goto("file:///appcheck/appcheck.html"); }]]) {
  await go();
  await page.fill("#urls", targets);
  await page.click("#run");
  await page.waitForFunction(() => /^Done/.test(document.getElementById("status").textContent), null, { timeout: 120000 });
  const rows = await page.$$eval("#out tbody tr", (trs) => trs.map((tr) => [...tr.children].map((td) => td.innerText.replace(/\s+/g, " ").trim())));
  console.log(`\n=== ${label}: ${await page.$eval("#originNote", (e) => e.innerText.slice(0, 60))}...`);
  for (const r of rows) console.log(`${r[0].split(" ")[0].padEnd(9)} ${r[1].padEnd(20)} ${r[3].slice(0, 60).padEnd(60)} | ${r[2].slice(0, 110)}`);
  if (label.startsWith("served")) await page.screenshot({ path: "/out/appcheck-browser.png", fullPage: true });
}
await ctx.close();
