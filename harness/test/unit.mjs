// Unit checks for the broker's parsing/mapping layer. Runs inside the broker image:
//   docker compose run --rm -v ./test:/t:ro broker node /t/unit.mjs
import { decode, classifyPage, ssoGateway } from "/app/dist/formats.js";
import { mapHits, mapItem, guessMapping } from "/app/dist/map.js";
import { fillUrl, fillBody, fillRaw, cqlEscape, withParam } from "/app/dist/templates.js";
import { httpError } from "/app/dist/errors.js";
import { extract } from "/app/dist/steps.js";
import { Vault } from "/app/dist/vault.js";
import { CookieJar } from "/app/dist/httpx.js";
import { PasswordManager } from "/app/dist/password.js";
import { challenge } from "/app/dist/oauth.js";
import { createHash } from "node:crypto";
import { readFileSync, mkdtempSync, writeFileSync } from "node:fs";

let pass = 0, fail = 0;
const t = async (name, fn) => {
  try { await fn(); pass++; console.log(`ok   ${name}`); }
  catch (e) { fail++; console.log(`FAIL ${name}: ${e.message}`); }
};
const eq = (a, b) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`${JSON.stringify(a)} != ${JSON.stringify(b)}`); };
const ok = (c, m = "expected truthy") => { if (!c) throw new Error(m); };
const txt = (text, ct = "") => ({ contentType: ct, text, bytes: text.length });

function tinyPdf(line) {
  const objs = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 100] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
    null,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  ];
  const stream = `BT /F1 12 Tf 10 50 Td (${line}) Tj ET`;
  objs[3] = `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  let out = "%PDF-1.4\n";
  const offs = [];
  objs.forEach((o, i) => { offs.push(out.length); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const x = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + offs.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("");
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`;
  return Buffer.from(out, "latin1");
}

await t("CQL multi-word query is encoded exactly once", () => {
  const cql = fillRaw('text ~ "{query}"', { query: 'leave "policy" 2024' }, cqlEscape);
  eq(cql, 'text ~ "leave \\"policy\\" 2024"');
  const path = fillUrl("/rest/api/search?cql={cql}", { cql });
  eq(decodeURIComponent(path.split("cql=")[1]), cql);
  ok(!path.includes("%25"), "double-encoded");
});
await t("JSON and XML bodies escape the query for their syntax", () => {
  eq(fillBody('{"q":"{query}"}', { query: 'a"b\\c' }, "application/json"), '{"q":"a\\"b\\\\c"}');
  eq(fillBody("<q>{query}</q>", { query: "<x>&" }, "text/xml"), "<q>&lt;x&gt;&amp;</q>");
});
await t("withParam replaces page parameters", () => eq(withParam("/s?q=a&page=1", "page", 3), "/s?q=a&page=3"));

await t("Confluence /rest/api/search hits with excerpt, highlights stripped", async () => {
  const body = { results: [{ content: { id: "123", title: "Leave @@@hl@@@policy@@@endhl@@@" }, excerpt: "the @@@hl@@@policy@@@endhl@@@ says", url: "/display/HR/Leave" }] };
  const doc = await decode(txt(JSON.stringify(body), "application/json"), "auto");
  const hits = mapHits(doc, { list: "results", id: "content.id", title: "content.title|title", snippet: "excerpt", url: "url" }, "https://c.test");
  eq(hits, [{ id: "123", title: "Leave policy", url: "https://c.test/display/HR/Leave", snippet: "the policy says" }]);
});
await t("CM9-style nested Value objects map with a guessed list", async () => {
  const body = { Results: [{ Uri: 9001, RecordTitle: { Value: "Board minutes" }, RecordNumber: { Value: "R/24/1" } }], TotalResults: 1 };
  const doc = await decode(txt(JSON.stringify(body), "application/json"), "auto");
  const g = guessMapping(doc.data);
  ok(g && g.list === "Results", `guessed ${JSON.stringify(g)}`);
  const hits = mapHits(doc, { id: "Uri", title: "RecordTitle.Value" }, "https://cm9.test");
  eq(hits[0].id, "9001"); eq(hits[0].title, "Board minutes");
});
await t("XSSI-prefixed JSON parses", async () => {
  const doc = await decode(txt(")]}',\n{\"items\":[{\"id\":1,\"name\":\"x\"}]}", "application/json"), "auto");
  eq(doc.kind, "json"); eq(mapHits(doc, undefined, "https://a")[0].title, "x");
});
await t("SOAP XML with namespaces maps by plain names", async () => {
  const x = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><r:SearchResponse xmlns:r="urn:r"><r:Doc id="00042"><r:Title>Asset register</r:Title></r:Doc><r:Doc id="00043"><r:Title>Fleet</r:Title></r:Doc></r:SearchResponse></s:Body></s:Envelope>`;
  const doc = await decode(txt(x, "text/xml"), "auto");
  eq(doc.kind, "xml");
  const hits = mapHits(doc, { list: "Envelope.Body.SearchResponse.Doc", id: "@id", title: "Title" }, "https://x");
  eq(hits.map((h) => [h.id, h.title]), [["00042", "Asset register"], ["00043", "Fleet"]]);
});
await t("Single XML element still yields one hit", async () => {
  const doc = await decode(txt("<r><Doc id='1'><Title>Only</Title></Doc></r>", "application/xml"), "auto");
  eq(mapHits(doc, { list: "r.Doc", id: "@id", title: "Title" }, "https://x").length, 1);
});
await t("HTML table rows map via CSS selectors", async () => {
  const h = `<!doctype html><html><body><table><tr class="row"><td><a href="/doc/7">Seven</a></td><td class="s">sum 7</td></tr><tr class="row"><td><a href="/doc/8">Eight</a></td><td class="s">sum 8</td></tr></table></body></html>`;
  const doc = await decode(txt(h, "text/html"), "auto");
  const hits = mapHits(doc, { list: "tr.row", id: "a@href", title: "a", snippet: ".s" }, "https://h.test");
  eq(hits[1], { id: "/doc/8", title: "Eight", url: "https://h.test/doc/8", snippet: "sum 8" });
});
await t("HTML item text comes from main content without scripts", async () => {
  const doc = await decode(txt("<html><head><title>T</title><script>evil()</script></head><body><nav>menu</nav><main><h1>Hi</h1><p>Body text</p></main></body></html>", "text/html"), "auto");
  const item = mapItem(doc, undefined, "https://h");
  eq(item.title, "T"); ok(item.content.includes("Body text") && !item.content.includes("evil") && !item.content.includes("menu"), item.content);
});
await t("PDF text is extracted", async () => {
  const b = tinyPdf("Quarterly fleet report");
  const doc = await decode({ contentType: "application/pdf", base64: b.toString("base64"), bytes: b.length }, "auto");
  eq(doc.kind, "pdf"); ok(mapItem(doc, undefined, "").content.includes("Quarterly fleet report"));
});
await t("Unknown binary is described, not dumped", async () => {
  const doc = await decode({ contentType: "application/vnd.ms-excel", base64: "AAEC", bytes: 3 }, "auto");
  ok(mapItem(doc, undefined, "").content.startsWith("[application/vnd.ms-excel"));
});
await t("Login form page -> login_required", async () => {
  const doc = await decode(txt('<html><body><form action="j_security_check"><input type="password" name="p"></form></body></html>', "text/html"), "auto");
  eq(classifyPage(doc, "App", "app", "https://a")?.kind, "login_required");
});
for (const [name, html, url, want] of [
  ["SiteMinder", "<html><body><form action='/siteminderagent/forms/login.fcc'></form></body></html>", "", "SiteMinder"],
  ["WebSEAL", "<html><body><form action='/pkmslogin.form'></form></body></html>", "", "WebSEAL"],
  ["F5", "<html><body>x</body></html>", "https://a/my.policy", "F5"],
  ["ADFS", "<html><body>x</body></html>", "https://sts/adfs/ls/?wa=wsignin1.0", "ADFS"],
  ["Entra", "<html><body>x</body></html>", "https://login.microsoftonline.com/x", "Entra"],
  ["Shibboleth", "<html><body>x</body></html>", "https://idp/idp/profile/SAML2/Redirect/SSO", "Shibboleth"],
  ["SAML auto-post", "<html><body onload='document.forms[0].submit()'><form method='post'><input type='hidden' name='SAMLRequest' value='x'></form></body></html>", "", "SAML"],
]) await t(`SSO gateway fingerprint: ${name}`, () => ok((ssoGateway(html, url) ?? "").includes(want), ssoGateway(html, url)));
await t("IE-mode page -> unsupported", async () => {
  const doc = await decode(txt('<html><head><meta http-equiv="X-UA-Compatible" content="IE=8"></head><body>x</body></html>', "text/html"), "auto");
  eq(classifyPage(doc, "Old", "old", "https://o")?.kind, "unsupported");
});
await t("SignalR shell page -> unsupported", async () => {
  const doc = await decode(txt('<html><head><script src="/signalr/hubs"></script></head><body><div id="app"></div></body></html>', "text/html"), "auto");
  eq(classifyPage(doc, "Live", "live", "https://l")?.kind, "unsupported");
});
await t("401 Negotiate -> windows_login", () => eq(httpError("k", "K", 401, { "www-authenticate": "Negotiate" }, "").kind, "windows_login"));
await t("403.7 -> cert_renegotiation", () => eq(httpError("k", "K", 403, {}, "HTTP Error 403.7 - Forbidden: client certificate required").kind, "cert_renegotiation"));
await t("429 keeps Retry-After", () => eq(httpError("k", "K", 429, { "retry-after": "2" }, "").detail?.retryAfter, "2"));

// ---- stage 5: sign-in plumbing ------------------------------------------------------------------
await t("key/value selector: SharePoint Cells[Key=Title].Value", () =>
  eq(mapHits({ kind: "json", data: { rows: [{ Cells: { results: [{ Key: "Title", Value: "T1" }, { Key: "Path", Value: "/p/1" }] } }] } },
    { list: "rows", title: "Cells.results[Key=Title].Value", id: "Cells.results[Key=Path].Value" }, "https://s")[0], { id: "/p/1", title: "T1", url: undefined, snippet: undefined }));
await t("form bodies are form-encoded once", () => eq(fillBody("a={x}&b=1", { x: "R&D plan=1" }, "application/x-www-form-urlencoded"), "a=R%26D%20plan%3D1&b=1"));
await t("extract: css attribute, json path, regex", async () => {
  const h = await decode(txt('<html><body><input type="hidden" id="__VIEWSTATE" value="vs1"><input name="_csrf" value="c1"></body></html>', "text/html"), "auto");
  eq([extract(h, "css:#__VIEWSTATE@value"), extract(h, "css:input[name=_csrf]@value"), extract(h, 'regex:name="_csrf" value="(\\w+)"')], ["vs1", "c1", "c1"]);
  eq(extract({ kind: "json", data: { d: { GetContextWebInformation: { FormDigestValue: "0xAB" } } } }, "json:d.GetContextWebInformation.FormDigestValue"), "0xAB");
});
await t("vault: sealed at rest, bound to person and app, unreadable with another key", () => {
  const f = `${mkdtempSync("/tmp/v")}/vault.json`;
  const v = new Vault(f, "k1");
  v.set("alice@lab.test", "password:x", { password: "pw-PLAINTEXT" });
  const raw = readFileSync(f, "utf8");
  ok(!raw.includes("PLAINTEXT"), "plaintext on disk");
  eq(new Vault(f, "k1").get("alice@lab.test", "password:x"), { password: "pw-PLAINTEXT" });
  eq(new Vault(f, "k2").get("alice@lab.test", "password:x"), undefined);
  const moved = JSON.parse(raw); moved["bob@lab.test"] = moved["alice@lab.test"]; writeFileSync(f, JSON.stringify(moved));
  eq(new Vault(f, "k1").get("bob@lab.test", "password:x"), undefined);
});
await t("cookie jar: keeps, replaces, deletes on Max-Age=0, per origin", () => {
  const j = new CookieJar();
  j.store("https://a.test/x", ["S=1; Path=/; HttpOnly", "T=2"]);
  j.store("https://a.test/y", ["S=3", "T=; Max-Age=0"]);
  eq(j.header("https://a.test/z"), "S=3");
  eq(j.header("https://b.test/"), undefined);
});
await t("Digest response matches RFC 7616 (MD5, qop=auth)", () => {
  const app = { name: "d", baseUrl: "https://d", password: { scheme: "digest", fields: ["username", "password"] } };
  const vault = { get: () => ({ username: "Mufasa", password: "Circle Of Life" }), has: () => true };
  const pm = new PasswordManager({ d: app }, vault, { issue: () => "x" }, () => {});
  pm.learn("u", app, 'Digest realm="testrealm@host.com", qop="auth", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"', false);
  const h = pm.authorize("u", app, "GET", "https://d/dir/index.html");
  const p = Object.fromEntries([...h.matchAll(/(\w+)=(?:"([^"]*)"|([^,\s]*))/g)].map((m) => [m[1], m[2] ?? m[3]]));
  const md5 = (x) => createHash("md5").update(x).digest("hex");
  const want = md5(`${md5("Mufasa:testrealm@host.com:Circle Of Life")}:${p.nonce}:${p.nc}:${p.cnonce}:auth:${md5("GET:/dir/index.html")}`);
  eq([p.response, p.nc, p.uri], [want, "00000001", "/dir/index.html"]);
});
await t("step-up challenge parsed (RFC 9470)", () =>
  eq(challenge('Bearer error="insufficient_user_authentication", error_description="x", acr_values="phr"'), { error: "insufficient_user_authentication", acr: "phr", maxAge: undefined }));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
