// SIMULATED cert-gated line-of-business apps (test double). Mutual TLS is enforced at
// the TLS layer (like nginx `ssl_verify_client on`) against the simulated Entrust CA;
// entitlements come from the client certificate CN. Behaviour is keyed by Host.
const https = require("node:https"), http = require("node:http"), fs = require("node:fs");
const ORIGINS = (process.env.LIBRECHAT_ORIGIN || "").split(",");
const HOSTS = {
  "records.internal.test": { mode: "records", cors: "full" },
  "claims.internal.test":  { mode: "claims",  cors: "full" },
  "nocors.internal.test":  { mode: "records", cors: "none" },
  "cm9.internal.test":     { mode: "cm9",     cors: "full" },   // SIMULATED Content Manager 9 ServiceAPI
  "strict.internal.test":  { mode: "records", cors: "origin-only" }, // origin allowed, custom headers not
  // Patterns the checker must classify (all still behind mTLS, as on a PKI-only network):
  "saml.internal.test":    { mode: "saml",    cors: "full" },  // no session -> 302 to SAML IdP
  "oidc.internal.test":    { mode: "oidc",    cors: "full" },  // no session -> 302 to OIDC authorize
  "kerb.internal.test":    { mode: "kerb",    cors: "full" },  // 401 WWW-Authenticate: Negotiate
  "session.internal.test": { mode: "session", cors: "full" },  // cert at /login, then cookie for /api
  "html.internal.test":    { mode: "html",    cors: "full" },  // web UI only, no JSON API
  // Stage 4 edge cases
  "xml.internal.test":      { mode: "soap",      cors: "full" },   // SOAP: search is a read-only POST
  "pdf.internal.test":      { mode: "pdf",       cors: "full" },   // documents are PDFs
  "paged.internal.test":    { mode: "paged",     cors: "full" },   // 2 results per page
  "ratelimit.internal.test":{ mode: "ratelimit", cors: "full" },   // every other request: 429 Retry-After: 1
  "slow.internal.test":     { mode: "slow",      cors: "full" },   // answers after 20 s
  "large.internal.test":    { mode: "large",     cors: "full" },   // 3 MB response
  "ie.internal.test":       { mode: "ie",        cors: "full" },   // IE-mode page
  "signalr.internal.test":  { mode: "signalr",   cors: "full" },   // SignalR shell page
  "smlogin.internal.test":  { mode: "smlogin",   cors: "full" },   // SiteMinder login form, 200
  "multi.internal.test":    { mode: "multi",     cors: "full" },   // needs the person's Ops certificate
  "portal.internal.test":   { mode: "portal",    cors: "full" },   // HTML-only search UI
  // Stage 5: multi-step web apps (all still behind mTLS)
  "sharepoint.internal.test": { mode: "sharepoint", cors: "full" }, // POST needs X-RequestDigest from /_api/contextinfo
  "webforms.internal.test":   { mode: "webforms",   cors: "full" }, // ASP.NET postback: __VIEWSTATE + __EVENTVALIDATION
  "xsrf.internal.test":       { mode: "xsrf",       cors: "full" }, // XSRF-TOKEN cookie must be echoed as X-XSRF-TOKEN
  "mfasession.internal.test": { mode: "mfasession", cors: "full" }, // session cookie only after a TOTP sign-in page
};
const TOTP_SEEDS = { alice: "alice-totp-seed-NOT-SECRET", bob: "bob-totp-seed-NOT-SECRET" };
function totp(seed, t = Date.now()) {
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = require("node:crypto").createHmac("sha1", Buffer.from(seed)).update(ctr).digest();
  const o = h[h.length - 1] & 0xf;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
const rnd = () => require("node:crypto").randomBytes(18).toString("base64url");
const digests = new Map();   // sharepoint form digest -> { cn, exp }
const viewstates = new Map(); // webforms viewstate -> { cn, ev }
const xsrfTokens = new Map(); // xsrf token -> cn
const mfaSessions = new Map(); // MFASESSION -> cn
const cookieVal = (cookie, name) => (new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(cookie) || [])[1];
const MULTI = ["sharepoint", "webforms", "xsrf", "mfasession"];
const ITEMS = [{ id: "M-1", title: "Depot maintenance schedule", acl: ["alice", "bob"] }, { id: "M-2", title: "Depot security review (restricted)", acl: ["alice"] }];
const RECORDS = [
  { id: "REC-1001", title: "Roadmap briefing pack", snippet: "Briefing on the platform roadmap", acl: ["alice", "bob"] },
  { id: "REC-2002", title: "Restricted: roadmap risk register", snippet: "Protected risk items", acl: ["alice"] },
];
const DOCS = [
  { id: "D-77", name: "Claim 77 assessment (roadmap dependency)", summary: "Assessment notes", acl: ["alice", "bob"] },
  { id: "D-78", name: "Claim 78 R&D \"plan\" review", summary: "Special chars doc", acl: ["alice"] },
];
const log = [];
const rateCount = {};
function tinyPdf(line) {
  const objs = ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 100] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>", null,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"];
  const stream = `BT /F1 12 Tf 10 50 Td (${line}) Tj ET`;
  objs[3] = `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  let out = "%PDF-1.4\n"; const offs = [];
  objs.forEach((o, i) => { offs.push(out.length); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const x = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + offs.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("");
  return Buffer.from(out + `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`, "latin1");
}
const readBody = (req) => new Promise((r) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => r(b)); });
const html = (res, code, body, h = {}) => { res.writeHead(code, { "content-type": "text/html; charset=utf-8", ...h }); res.end(body); };
const send = (res, code, obj, h = {}) => { res.writeHead(code, { "content-type": "application/json", ...h }); res.end(JSON.stringify(obj)); };

https.createServer({
  key: fs.readFileSync("/certs/server.key"), cert: fs.readFileSync("/certs/server.crt"),
  ca: fs.readFileSync("/certs/ca.crt"), requestCert: true, rejectUnauthorized: true,
}, async (req, res) => {
  const host = (req.headers.host || "").split(":")[0];
  const hostPort = req.headers.host || host;
  const cfg = HOSTS[host];
  const cn = req.socket.getPeerCertificate()?.subject?.CN;
  const u = new URL(req.url, `https://${host}`);
  const ou = req.socket.getPeerCertificate()?.subject?.OU;
  log.push({ host, method: req.method, path: u.pathname + u.search, cn, ou, origin: req.headers.origin, actingVia: req.headers["x-acting-via"] });
  console.log(JSON.stringify(log.at(-1)));
  if (!cfg) return send(res, 404, { error: "unknown host" });
  const cors = {};
  if (cfg.cors !== "none" && ORIGINS.includes(req.headers.origin)) {
    cors["access-control-allow-origin"] = req.headers.origin;
    cors["access-control-allow-credentials"] = "true";
    cors["vary"] = "Origin";
  }
  if (req.method === "OPTIONS") {
    if (cfg.cors !== "none") cors["access-control-allow-methods"] = "GET, POST";
    if (cfg.cors === "full") cors["access-control-allow-headers"] = req.headers["access-control-request-headers"] || "";
    res.writeHead(204, cors); return res.end();
  }
  if (req.method !== "GET" && cfg.mode !== "soap" && !MULTI.includes(cfg.mode)) return send(res, 405, { error: "read-only" }, cors);
  const match = (text, q) => text.toLowerCase().includes((q || "").toLowerCase());
  const cookie = req.headers.cookie || "";
  if (cfg.mode === "saml") {
    res.writeHead(302, { location: `https://idp.internal.test/saml2/sso?SAMLRequest=fZJNT8MwDIbv%2B&RelayState=${encodeURIComponent(u.pathname)}`, ...cors }); return res.end();
  }
  if (cfg.mode === "oidc") {
    res.writeHead(302, { location: `https://sso.internal.test:8443/realms/corp/protocol/openid-connect/auth?client_id=legacy&response_type=code&redirect_uri=${encodeURIComponent(`https://${host}/cb`)}`, ...cors }); return res.end();
  }
  if (cfg.mode === "kerb") {
    res.writeHead(401, { "www-authenticate": "Negotiate", "content-type": "text/html", ...cors }); return res.end("<html>401 Unauthorized</html>");
  }
  if (cfg.mode === "session") {
    if (u.pathname === "/login") { res.writeHead(302, { location: "/api/items", "set-cookie": `JSESSIONID=${cn}-sess; Path=/; Secure; HttpOnly`, ...cors }); return res.end(); }
    if (!/JSESSIONID=/.test(cookie)) { res.writeHead(302, { location: "/login", ...cors }); return res.end(); }
    return send(res, 200, { items: [{ id: "S-1", title: "Session item" }] }, cors);
  }
  if (cfg.mode === "html") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "set-cookie": "ASP.NET_SessionId=abc; path=/; secure; HttpOnly", ...cors });
    return res.end("<!doctype html><html><head><title>Legacy Portal</title></head><body><form action=\"/search\"><input name=q></form></body></html>");
  }
  if (cfg.mode === "soap") {
    const DOCS2 = [{ id: "00042", title: "Asset register 2026", acl: ["alice", "bob"] }, { id: "00043", title: "Asset disposal (restricted)", acl: ["alice"] }];
    if (req.method === "POST" && u.pathname === "/Search.asmx") {
      const body = await readBody(req);
      const term = (/<Term>([\s\S]*?)<\/Term>/.exec(body) || [])[1] || "";
      const rows = DOCS2.filter((d) => d.acl.includes(cn) && match(d.title, term.replace(/&amp;/g, "&")));
      res.writeHead(200, { "content-type": "text/xml; charset=utf-8", ...cors });
      return res.end(`<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><SearchResponse xmlns="urn:sim-assets"><SearchResult>${rows.map((d) => `<Doc id="${d.id}"><Title>${d.title}</Title></Doc>`).join("")}</SearchResult></SearchResponse></soap:Body></soap:Envelope>`);
    }
    if (req.method === "POST") return send(res, 405, { error: "only search is POST" }, cors);
    const d = DOCS2.find((x) => x.id === u.searchParams.get("id"));
    if (u.pathname === "/Document.asmx/Get" && d && d.acl.includes(cn)) {
      res.writeHead(200, { "content-type": "text/xml", ...cors });
      return res.end(`<?xml version="1.0"?><Document id="${d.id}"><Title>${d.title}</Title><Body>Asset text for ${d.title}</Body></Document>`);
    }
    return send(res, 404, { error: "not found" }, cors);
  }
  if (cfg.mode === "pdf") {
    if (u.pathname === "/api/search") return send(res, 200, { results: [{ id: "F-1", title: "Fleet report (PDF)" }].filter((r) => match(r.title, u.searchParams.get("q"))) }, cors);
    if (u.pathname === "/files/F-1.pdf") { const b = tinyPdf(`Fleet report for ${cn}: 12 vehicles serviced`); res.writeHead(200, { "content-type": "application/pdf", "content-length": b.length, ...cors }); return res.end(b); }
    return send(res, 404, { error: "not found" }, cors);
  }
  if (cfg.mode === "paged") {
    const page = Number(u.searchParams.get("page") || 1);
    const all = Array.from({ length: 6 }, (_, i) => ({ id: `P-${i + 1}`, title: `Paged result ${i + 1}` }));
    return send(res, 200, { page, items: all.slice((page - 1) * 2, page * 2) }, cors);
  }
  if (cfg.mode === "ratelimit") {
    const n = (rateCount[cn] = (rateCount[cn] || 0) + 1);
    if (n % 2 === 1) return send(res, 429, { error: "slow down" }, { "retry-after": "1", ...cors });
    return send(res, 200, { results: [{ id: "RL-1", title: "Rate limited result" }] }, cors);
  }
  if (cfg.mode === "slow") { await new Promise((r) => setTimeout(r, 20000)); return send(res, 200, { results: [] }, cors); }
  if (cfg.mode === "large") return send(res, 200, { results: [{ id: "L-1", title: "Big", blob: "x".repeat(3_000_000) }] }, cors);
  if (cfg.mode === "ie") return html(res, 200, '<!doctype html><html><head><meta http-equiv="X-UA-Compatible" content="IE=8"><title>Legacy</title></head><body><object classid="clsid:0000"></object></body></html>', cors);
  if (cfg.mode === "signalr") return html(res, 200, '<!doctype html><html><head><script src="/signalr/hubs"></script><title>Live board</title></head><body><div id="board"></div></body></html>', cors);
  if (cfg.mode === "smlogin") return html(res, 200, '<!doctype html><html><head><title>Sign in</title></head><body><form method="post" action="/siteminderagent/forms/login.fcc"><input name="USER"><input type="password" name="PASSWORD"><input type="hidden" name="SMAGENTNAME" value="x"></form></body></html>', cors);
  if (cfg.mode === "multi") {
    if (ou !== "Ops") return send(res, 403, { error: `This app needs your Ops certificate (got OU=${ou})` }, cors);
    if (u.pathname === "/api/search") return send(res, 200, { results: [{ id: "OPS-1", title: `Ops roster (seen as ${cn}, OU=${ou})` }] }, cors);
    return send(res, 200, { id: "OPS-1", title: "Ops roster", body: "Ops detail" }, cors);
  }
  if (cfg.mode === "portal") {
    const ROWS = [{ id: 7, title: "Depot opening hours", sum: "Hours for all depots" }, { id: 8, title: "Depot contacts", sum: "Phone list" }];
    if (u.pathname === "/search") {
      const rows = ROWS.filter((r) => match(r.title + r.sum, u.searchParams.get("q")));
      return html(res, 200, `<!doctype html><html><head><title>Portal search</title></head><body><nav>Home | Search</nav><table id="results">${rows.map((r) => `<tr class="hit"><td><a href="/doc/${r.id}">${r.title}</a></td><td class="sum">${r.sum}</td></tr>`).join("")}</table></body></html>`, cors);
    }
    const m = /^\/doc\/(\d+)$/.exec(u.pathname);
    const r = m && ROWS.find((x) => String(x.id) === m[1]);
    if (r) return html(res, 200, `<!doctype html><html><head><title>${r.title}</title><script>track()</script></head><body><nav>Home</nav><main><h1>${r.title}</h1><p>${r.sum}. Visible to ${cn}.</p></main></body></html>`, cors);
    return html(res, 404, "<html><body>Not found</body></html>", cors);
  }
  const visible = (q) => ITEMS.filter((r) => r.acl.includes(cn) && match(r.title, q));
  if (cfg.mode === "sharepoint") {
    if (req.method === "POST" && u.pathname === "/sites/ops/_api/contextinfo") {
      const d = `0x${require("node:crypto").randomBytes(32).toString("hex").toUpperCase()},${new Date().toUTCString()}`;
      digests.set(d, { cn, exp: Date.now() + 30000 });
      return send(res, 200, { d: { GetContextWebInformation: { __metadata: { type: "SP.ContextWebInformation" }, FormDigestTimeoutSeconds: 30, FormDigestValue: d, WebFullUrl: `https://${hostPort}/sites/ops` } } }, cors);
    }
    if (req.method === "POST" && u.pathname === "/sites/ops/_api/search/postquery") {
      const dg = digests.get(req.headers["x-requestdigest"]);
      if (!dg || dg.cn !== cn || dg.exp < Date.now())
        return send(res, 403, { error: { code: "-2130575251, Microsoft.SharePoint.SPException", message: { lang: "en-US", value: "The security validation for this page is invalid and might be corrupted. Please use your web browser's Back button to try your operation again." } } }, cors);
      let q = ""; try { q = JSON.parse(await readBody(req)).request.Querytext; } catch {}
      const rows = visible(q).map((r) => ({ Cells: { results: [{ Key: "Title", Value: r.title, ValueType: "Edm.String" }, { Key: "Path", Value: `https://${hostPort}/sites/ops/_api/items/${r.id}`, ValueType: "Edm.String" }, { Key: "HitHighlightedSummary", Value: `<c0>${r.title}</c0> <ddd/>`, ValueType: "Edm.String" }] } }));
      return send(res, 200, { d: { postquery: { __metadata: { type: "Microsoft.Office.Server.Search.REST.SearchResult" }, ElapsedTime: 12, PrimaryQueryResult: { RelevantResults: { RowCount: rows.length, Table: { Rows: { results: rows } }, TotalRows: rows.length } } } } }, cors);
    }
    const m = /^\/sites\/ops\/_api\/items\/(M-\d+)$/.exec(u.pathname);
    const r = m && ITEMS.find((x) => x.id === m[1] && x.acl.includes(cn));
    if (r) return send(res, 200, { d: { __metadata: { type: "SP.Data.DocsItem" }, Title: r.title, Body: `<div>SharePoint body of ${r.title} for ${cn}</div>` } }, cors);
    return send(res, 404, { error: { message: { value: "File Not Found." } } }, cors);
  }
  if (cfg.mode === "webforms") {
    const form = (rows, err = "") => {
      const vs = rnd(), ev = rnd();
      viewstates.set(vs, { cn, ev });
      return html(res, err ? 500 : 200, `<!doctype html><html><head><title>${err ? "Runtime Error" : "Records Search"}</title></head><body>${err ? `<h1>Server Error in '/' Application.</h1><h2><i>${err}</i></h2>` : ""}
<form method="post" action="./Search.aspx" id="form1"><input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="${vs}"><input type="hidden" name="__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="BBBC20B8"><input type="hidden" name="__EVENTVALIDATION" id="__EVENTVALIDATION" value="${ev}">
<input name="ctl00$Main$txtQuery" id="ctl00_Main_txtQuery"><input type="submit" name="ctl00$Main$btnSearch" value="Search">
<table id="ctl00_Main_gvResults">${rows.map((r) => `<tr class="row"><td><a href="/Record.aspx?id=${r.id}">${r.title}</a></td></tr>`).join("")}</table></form></body></html>`, cors);
    };
    if (u.pathname === "/Search.aspx" && req.method === "GET") return form([]);
    if (u.pathname === "/Search.aspx" && req.method === "POST") {
      const p = new URLSearchParams(await readBody(req));
      const st = viewstates.get(p.get("__VIEWSTATE"));
      if (!st || st.cn !== cn || st.ev !== p.get("__EVENTVALIDATION")) return form([], "Validation of viewstate MAC failed.");
      viewstates.delete(p.get("__VIEWSTATE"));
      return form(visible(p.get("ctl00$Main$txtQuery") || ""));
    }
    const r = u.pathname === "/Record.aspx" && ITEMS.find((x) => x.id === u.searchParams.get("id") && x.acl.includes(cn));
    if (r) return html(res, 200, `<!doctype html><html><head><title>${r.title}</title></head><body><div id="content"><h1>${r.title}</h1><p>WebForms record for ${cn}.</p></div></body></html>`, cors);
    return html(res, 404, "<h1>The resource cannot be found.</h1>", cors);
  }
  if (cfg.mode === "xsrf") {
    if (u.pathname === "/api/me" && req.method === "GET") {
      const t = rnd(); xsrfTokens.set(t, cn);
      return send(res, 200, { user: cn }, { "set-cookie": `XSRF-TOKEN=${t}; Path=/; Secure; SameSite=None`, ...cors });
    }
    if (u.pathname === "/api/search" && req.method === "POST") {
      const ck = cookieVal(cookie, "XSRF-TOKEN"), hd = req.headers["x-xsrf-token"];
      if (!ck || ck !== hd || xsrfTokens.get(hd) !== cn) return send(res, 403, { error: "Invalid CSRF Token 'null' was found on the request parameter '_csrf' or header 'X-XSRF-TOKEN'." }, cors);
      let q = ""; try { q = JSON.parse(await readBody(req)).query; } catch {}
      return send(res, 200, { content: visible(q).map((r) => ({ id: r.id, title: r.title })) }, cors);
    }
    const m = /^\/api\/items\/(M-\d+)$/.exec(u.pathname);
    const r = m && ITEMS.find((x) => x.id === m[1] && x.acl.includes(cn));
    if (r) return send(res, 200, { id: r.id, title: r.title, body: `XSRF-protected app item for ${cn}` }, cors);
    return send(res, 404, { error: "not found" }, cors);
  }
  if (cfg.mode === "mfasession") {
    if (u.pathname === "/login") {
      const ret = u.searchParams.get("return") || "/";
      if (req.method === "POST") {
        const code = new URLSearchParams(await readBody(req)).get("code");
        if (code && [-30000, 0, 30000].some((w) => totp(TOTP_SEEDS[cn] || "", Date.now() + w) === code.trim())) {
          const sid = rnd(); mfaSessions.set(sid, cn);
          res.writeHead(302, { location: ret.startsWith("/") ? ret : "/", "set-cookie": `MFASESSION=${sid}; Path=/; Secure; HttpOnly; SameSite=None`, ...cors }); return res.end();
        }
      }
      return html(res, 200, `<!doctype html><html><head><title>Verify it's you</title></head><body><form method="post" action="/login?return=${encodeURIComponent(ret)}"><h1>Verify it's you, ${cn}</h1><p>${req.method === "POST" ? "That code didn't work." : "Enter the code from your authenticator app."}</p><input name="code" id="code" autocomplete="one-time-code"><button id="verify">Verify</button></form></body></html>`, cors);
    }
    if (mfaSessions.get(cookieVal(cookie, "MFASESSION")) !== cn) { res.writeHead(302, { location: `/login?return=${encodeURIComponent(u.pathname + u.search)}`, ...cors }); return res.end(); }
    if (u.pathname === "/") return html(res, 200, "<!doctype html><html><head><title>Depot app</title></head><body>Signed in.</body></html>", cors);
    if (u.pathname === "/api/search") return send(res, 200, { results: visible(u.searchParams.get("q")).map((r) => ({ id: r.id, title: r.title })) }, cors);
    const m = /^\/api\/items\/(M-\d+)$/.exec(u.pathname);
    const r = m && ITEMS.find((x) => x.id === m[1] && x.acl.includes(cn));
    if (r) return send(res, 200, { id: r.id, title: r.title, body: `MFA-gated item for ${cn}` }, cors);
    return send(res, 404, { error: "not found" }, cors);
  }
  if (cfg.mode === "cm9") {
    // Shape follows the CM9 ServiceAPI: {Results:[{Uri, TrimType, RecordNumber:{Value}, RecordTitle:{Value}}], TotalResults, ...}
    const CM = [
      { Uri: 9000000101, RecordNumber: "D26/1041", RecordTitle: "Roadmap - steering committee minutes", acl: ["alice", "bob"] },
      { Uri: 9000000102, RecordNumber: "D26/1042", RecordTitle: "Roadmap - restricted board paper", acl: ["alice"] },
    ];
    const shape = (r) => ({ RecordNumber: { Value: r.RecordNumber }, RecordTitle: { Value: r.RecordTitle }, TrimType: "Record", Uri: r.Uri });
    const wrap = (rows) => ({ Results: rows.map(shape), PropertiesAndFields: {}, TotalResults: rows.length, MinimumCount: rows.length, Count: 0, HasMoreItems: false, TrimType: "Record", ResponseStatus: {} });
    if (u.pathname === "/ServiceAPI/Record") {
      const q = /^(anyWord|title):(.+)$/i.exec(u.searchParams.get("q") || "");
      if (!q) return send(res, 500, { ResponseStatus: { ErrorCode: "TrimParserException", Message: "Unable to parse search string" } }, cors);
      return send(res, 200, wrap(CM.filter((r) => r.acl.includes(cn) && match(r.RecordTitle, q[2]))), cors);
    }
    const m = /^\/ServiceAPI\/Record\/(\d+)$/.exec(u.pathname);
    if (m) {
      const r = CM.find((x) => String(x.Uri) === m[1]);
      if (!r || !r.acl.includes(cn)) return send(res, 404, { ResponseStatus: { ErrorCode: "ApplicationException", Message: "Record not found or access denied" } }, cors);
      return send(res, 200, wrap([r]), cors);
    }
    return send(res, 404, { ResponseStatus: { ErrorCode: "NotFound" } }, cors);
  }
  if (cfg.mode === "records") {
    if (u.pathname === "/api/search") {
      const q = u.searchParams.get("q");
      return send(res, 200, { results: RECORDS.filter((r) => r.acl.includes(cn) && match(r.title + r.snippet, q))
        .map(({ acl, ...r }) => ({ ...r, url: `https://${host}/records/${r.id}` })) }, cors);
    }
    const m = /^\/api\/records\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const r = RECORDS.find((x) => x.id === decodeURIComponent(m[1]));
      if (!r) return send(res, 404, { error: "not found" }, cors);
      if (!r.acl.includes(cn)) return send(res, 403, { error: "forbidden" }, cors);
      const { acl, ...pub } = r;
      return send(res, 200, { ...pub, url: `https://${host}/records/${r.id}`, body: `Full text of ${r.title}`, classification: "internal (simulated)" }, cors);
    }
  } else {
    if (u.pathname === "/v1/documents:search") {
      const q = u.searchParams.get("term");
      return send(res, 200, { items: DOCS.filter((d) => d.acl.includes(cn) && match(d.name + d.summary, q)).map(({ acl, ...d }) => d) }, cors);
    }
    const m = /^\/v1\/documents\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const d = DOCS.find((x) => x.id === decodeURIComponent(m[1]));
      if (!d) return send(res, 404, { error: "not found" }, cors);
      if (!d.acl.includes(cn)) return send(res, 403, { error: "forbidden" }, cors);
      const { acl, ...pub } = d;
      return send(res, 200, { ...pub, pages: 4 }, cors);
    }
  }
  send(res, 404, { error: "not found" }, cors);
}).listen(8443, () => console.log("sim-pki-apps on :8443 (mTLS)"));

const tls = require("node:tls");
const keys = { key: fs.readFileSync("/certs/server.key"), cert: fs.readFileSync("/certs/server.crt"), ca: fs.readFileSync("/certs/ca.crt") };
const corsFor = (req) => ORIGINS.includes(req.headers.origin) ? { "access-control-allow-origin": req.headers.origin, "access-control-allow-credentials": "true", vary: "Origin" } : {};

// IIS-style "require certificate on /secure only": no certificate at the handshake, then a
// renegotiation to ask for one. TLS 1.3 has no renegotiation, so IIS answers 403.7 instead.
https.createServer({ ...keys, requestCert: false }, (req, res) => {
  const cors = corsFor(req);
  if (req.method === "OPTIONS") { res.writeHead(204, { ...cors, "access-control-allow-headers": req.headers["access-control-request-headers"] || "" }); return res.end(); }
  log.push({ host: "renego", path: req.url, tls: req.socket.getProtocol() }); console.log(JSON.stringify(log.at(-1)));
  if (!req.url.startsWith("/secure")) return send(res, 200, { results: [{ id: "PUB-1", title: "Public notice" }] }, cors);
  if (req.socket.getProtocol() === "TLSv1.3")
    return html(res, 403, "<html><head><title>403 - Forbidden: Access is denied.</title></head><body><h2>HTTP Error 403.7 - Forbidden</h2><p>The page you are attempting to access requires your browser to have a Secure Sockets Layer (SSL) client certificate that the Web server recognizes.</p></body></html>", cors);
  req.socket.renegotiate({ requestCert: true, rejectUnauthorized: true }, (e) => {
    if (e) return html(res, 403, "<h2>HTTP Error 403.7 - Forbidden</h2>", cors);
    send(res, 200, { results: [{ id: "SEC-1", title: `Secure item for ${req.socket.getPeerCertificate()?.subject?.CN}` }] }, cors);
  });
}).listen(8444);

// Optional client certificate: use it if offered, otherwise fall back to a login page.
https.createServer({ ...keys, requestCert: true, rejectUnauthorized: false }, (req, res) => {
  const cors = corsFor(req);
  const cn = req.socket.authorized ? req.socket.getPeerCertificate()?.subject?.CN : null;
  log.push({ host: "optcert", path: req.url, cn }); console.log(JSON.stringify(log.at(-1)));
  if (!cn) return html(res, 200, '<!doctype html><html><head><title>Sign in</title></head><body><form action="/login.aspx" method="post"><input name="u"><input type="password" name="p"></form></body></html>', cors);
  send(res, 200, { results: [{ id: "OPT-1", title: `Optional-cert item for ${cn}` }] }, cors);
}).listen(8445);

// Plain http:// app (no TLS at all), still common inside old networks.
http.createServer((req, res) => {
  const cors = corsFor(req);
  log.push({ host: "plain", path: req.url }); console.log(JSON.stringify(log.at(-1)));
  send(res, 200, { results: [{ id: "H-1", title: "Plain http notice" }] }, cors);
}).listen(8080);

// Test-only side channel so the test can see which cert each request arrived with.
http.createServer((req, res) => {
  if (req.url === "/__reset") log.length = 0;
  send(res, 200, log);
}).listen(8081);
