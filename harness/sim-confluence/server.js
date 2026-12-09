// SIMULATED Confluence Data Center REST API (test double, not Atlassian software).
// Mirrors the DC behaviours the broker depends on: Bearer PAT auth, CQL on
// /rest/api/content/search, content objects WITHOUT excerpt (excerpt only exists on
// /rest/api/search), permission-trimmed results, 404 for pages the caller cannot view.
const http = require("node:http");

const PATS = { // token -> username (deliberately fake values; real DC PATs are opaque base64 strings)
  "sim-pat-alice-NOT-A-REAL-TOKEN": "alice",
  "sim-pat-bob-NOT-A-REAL-TOKEN": "bob",
};
const SPACES = { ENG: ["alice", "bob"], HR: ["alice"] };
const PAGES = [
  { id: "65537", space: "ENG", title: "Platform Roadmap 2027", modified: 5,
    body: "<h1>Roadmap</h1><p>The platform&nbsp;roadmap covers the <strong>broker</strong> rollout and legacy app onboarding.</p>" },
  { id: "65538", space: "ENG", title: "Runbook: Certificate Renewal", modified: 3,
    body: "<p>Steps to renew Entrust certificates before expiry.</p><ac:structured-macro ac:name=\"info\"><ac:rich-text-body><p>Renew 30 days early.</p></ac:rich-text-body></ac:structured-macro>" },
  { id: "98305", space: "HR", title: "Quarterly Budget Review", modified: 9,
    body: "<p>Confidential: quarterly budget figures and staffing roadmap for HR.</p>" },
];
const tokens = (s) => s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const view = (p, base) => ({
  id: p.id, type: "page", status: "current", title: p.title,
  _links: { webui: `/display/${p.space}/${encodeURIComponent(p.title).replace(/%20/g, "+")}`,
            self: `${base}/rest/api/content/${p.id}` },
  _expandable: { container: `/rest/api/space/${p.space}`, body: "", version: "", space: `/rest/api/space/${p.space}` },
});
const json = (res, code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };

const ISSUES = [
  { key: "OPS-12", summary: "Roadmap: migrate depot scheduler", description: "Move the scheduler off the legacy host.", who: ["alice", "bob"] },
  { key: "SEC-3", summary: "Roadmap risk: certificate expiry", description: "Restricted security issue.", who: ["alice"] },
];
// SIMULATED Jira-style API on the same container (Host: jira.internal.test): Bearer PAT, JQL search.
function jira(req, res, u, user) {
  if (u.pathname === "/rest/api/2/search") {
    const q = (/text\s*~\s*"((?:[^"\\]|\\.)*)"/i.exec(u.searchParams.get("jql") || "") || [])[1];
    if (q === undefined) return json(res, 400, { errorMessages: ["Error in the JQL Query"] });
    const want = tokens(q);
    const rows = ISSUES.filter((i) => i.who.includes(user) && want.every((t) => tokens(i.summary + " " + i.description).includes(t)));
    return json(res, 200, { startAt: 0, maxResults: 50, total: rows.length, issues: rows.map((i) => ({ id: i.key, key: i.key, self: `/rest/api/2/issue/${i.key}`, fields: { summary: i.summary } })) });
  }
  const m = /^\/rest\/api\/2\/issue\/([A-Z]+-\d+)$/.exec(u.pathname);
  const i = m && ISSUES.find((x) => x.key === m[1]);
  if (i && i.who.includes(user)) return json(res, 200, { key: i.key, fields: { summary: i.summary, description: i.description } });
  return json(res, 404, { errorMessages: ["Issue does not exist or you do not have permission to see it."] });
}

http.createServer((req, res) => {
  const u = new URL(req.url, `http://${req.headers.host}`);
  const base = `http://${req.headers.host}`;
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || "");
  const user = m && PATS[m[1]];
  console.log(`${req.method} ${req.url} user=${user || "-"}`);
  if (!u.pathname.startsWith("/rest/api/")) return json(res, 404, { statusCode: 404, message: "Not found" });
  if (!user) { res.writeHead(401, { "content-type": "text/html", "www-authenticate": 'OAuth realm="http%3A%2F%2Fconfluence"' }); return res.end("<html><body>Unauthorized (401)</body></html>"); }
  if (req.method !== "GET") return json(res, 405, { statusCode: 405, message: "read-only simulator" });
  if ((req.headers.host || "").startsWith("jira.")) return jira(req, res, u, user);
  const can = (p) => SPACES[p.space].includes(user);

  if (u.pathname === "/rest/api/content/search") {
    const cql = u.searchParams.get("cql") || "";
    const q = /^\s*text\s*~\s*"((?:[^"\\]|\\.)*)"\s*(order by lastmodified desc)?\s*$/i.exec(cql);
    if (!q) return json(res, 400, { statusCode: 400, data: { authorized: false, valid: true, errors: [], successful: false }, message: `Could not parse cql : ${cql}` });
    const want = tokens(q[1].replace(/\\(.)/g, "$1"));
    const limit = Number(u.searchParams.get("limit") || 25);
    const hits = PAGES.filter(can)
      .filter((p) => { const have = new Set(tokens(p.title + " " + p.body.replace(/<[^>]+>/g, " "))); return want.length && want.every((t) => have.has(t)); })
      .sort((a, b) => b.modified - a.modified).slice(0, limit);
    return json(res, 200, { results: hits.map((p) => view(p, base)), start: 0, limit, size: hits.length,
      cqlQuery: cql, _links: { base, context: "" } });
  }
  // /rest/api/search: the endpoint that carries excerpts, with @@@hl@@@ highlight markers.
  if (u.pathname === "/rest/api/search") {
    const cql = u.searchParams.get("cql") || "";
    const q = /^\s*text\s*~\s*"((?:[^"\\]|\\.)*)"/i.exec(cql);
    if (!q) return json(res, 400, { statusCode: 400, message: `Could not parse cql : ${cql}` });
    const want = tokens(q[1].replace(/\\(.)/g, "$1"));
    const hl = (t) => t.replace(new RegExp(`\\b(${want.join("|")})\\b`, "gi"), "@@@hl@@@$1@@@endhl@@@");
    const hits = PAGES.filter(can).filter((p) => { const have = new Set(tokens(p.title + " " + p.body.replace(/<[^>]+>/g, " "))); return want.length && want.every((t) => have.has(t)); });
    return json(res, 200, { results: hits.map((p) => ({ content: view(p, base), title: hl(p.title), excerpt: hl(p.body.replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim().slice(0, 140)),
      url: view(p, base)._links.webui, resultGlobalContainer: { title: p.space }, entityType: "content", lastModified: "2026-11-30T02:11:00.000Z" })),
      start: 0, limit: 25, size: hits.length, totalSize: hits.length, cqlQuery: cql, _links: { base, context: "" } });
  }
  const c = /^\/rest\/api\/content\/(\d+)$/.exec(u.pathname);
  if (c) {
    const p = PAGES.find((x) => x.id === c[1]);
    if (!p || !can(p)) return json(res, 404, { statusCode: 404, message: `No content found with id: ContentId{id=${c[1]}}` });
    const out = view(p, base);
    const exp = (u.searchParams.get("expand") || "").split(",");
    if (exp.includes("body.storage")) out.body = { storage: { value: p.body, representation: "storage" } };
    if (exp.includes("space")) out.space = { key: p.space, name: p.space, type: "global" };
    if (exp.includes("version")) out.version = { number: 3, when: "2026-11-30T02:11:00.000Z" };
    return json(res, 200, out);
  }
  json(res, 404, { statusCode: 404, message: "Not found" });
}).listen(8090, () => console.log("sim-confluence on :8090"));
