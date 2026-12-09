// SIMULATED gateways in front of legacy apps (test doubles, not F5 / nginx / PingAccess software).
// ROLE=gateway, one TLS listener on :8443, by SNI host:
//   tlsgw.internal.test    TLS-terminating reverse proxy: requires the person's client certificate,
//                          checks its chain (issuing CA -> root) and revocation by OCSP, then forwards
//                          it to the app as headers (X-SSL-Client-Cert, nginx/F5 style). Headers of
//                          the same name sent by the client are stripped first.
//   pa.internal.test       PingAccess-style identity gateway: validates the OAuth access token from
//                          SIMULATED Ping (JWKS), strips any identity headers the client sent, and
//                          injects its own (X-PA-User + a signed X-PA-Identity JWT, incl. the agent act claim).
//   revoked.internal.test  an app whose server certificate was revoked (CRL + OCSP say so).
// ROLE=backend: the apps behind the gateways, plain HTTP on a network only the gateway reaches.
import https from "node:https";
import http from "node:http";
import fs from "node:fs";
import tls from "node:tls";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import * as jose from "jose";

const ROLE = process.env.ROLE || "gateway";
const PING = "https://ping.internal.test:9031";
const PAGE_ORIGIN = "https://page.lab.test";
const BACKEND = process.env.BACKEND || "http://gwbackend.internal.test:8080";
const log = (o) => console.log(JSON.stringify({ at: new Date().toISOString(), role: ROLE, ...o }));
const send = (res, code, obj, h = {}) => { res.writeHead(code, { "content-type": "application/json", ...h }); res.end(JSON.stringify(obj)); };
const cn = (subject) => /(?:^|\n|,\s*)CN=([^,\n]+)/.exec(subject || "")?.[1];

if (ROLE === "gateway") {
  // Trust for people's certificates: root + issuing CA (the usual "CA bundle" on a TLS proxy). Every SNI
  // context needs it, or the handshake asks for a certificate but can't verify the one it gets.
  const trust = fs.readFileSync("/certs/chain.crt");
  const ctx = (name) => tls.createSecureContext({ key: fs.readFileSync(`/certs/${name}.key`), cert: fs.readFileSync(`/certs/${name}.chain.crt`), ca: trust });
  const contexts = { "revoked.internal.test": ctx("revoked") };
  const fallback = ctx("gateway");

  // ---- OCSP (openssl ocsp, as an appliance would call its responder) ----
  const ocspCache = new Map();
  function ocsp(pem, serial) {
    const hit = ocspCache.get(serial);
    if (hit && hit.exp > Date.now()) return Promise.resolve(hit.status);
    const f = `/tmp/leaf-${serial}.pem`;
    fs.writeFileSync(f, pem);
    return new Promise((resolve) => execFile("openssl", ["ocsp", "-issuer", "/certs/int.crt", "-cert", f, "-url", "http://ocsp.internal.test:8080", "-CAfile", "/certs/chain.crt", "-timeout", "5"],
      (err, out, errOut) => {
        const status = /: good/.test(out) ? "good" : /: revoked/.test(out) ? "revoked" : "unknown";
        if (status !== "unknown") ocspCache.set(serial, { status, exp: Date.now() + 60_000 });
        if (status === "unknown") log({ event: "ocsp-error", out: String(out).slice(0, 300), err: String(errOut).slice(0, 300) });
        resolve(status);
      }));
  }

  // ---- PingAccess-style identity gateway ----
  const pingJwks = jose.createRemoteJWKSet(new URL(`${PING}/pf/JWKS`), { cooldownDuration: 5000 });
  const paKey = await jose.generateKeyPair("ES256", { extractable: true });
  const paJwks = { keys: [{ ...(await jose.exportJWK(paKey.publicKey)), kid: "pa-1", alg: "ES256", use: "sig" }] };

  const cors = (req, h = {}) => req.headers.origin === PAGE_ORIGIN ? { ...h, "access-control-allow-origin": PAGE_ORIGIN, "access-control-allow-credentials": "true", vary: "Origin" } : h;
  function forward(req, res, path, headers) {
    const clean = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !/^(x-ssl-|x-pa-|x-forwarded-|host$|authorization$|cookie$|dpop$)/i.test(k)));
    const up = http.request(`${BACKEND}${path}`, { method: req.method, headers: { ...clean, ...headers, "x-forwarded-for": req.socket.remoteAddress } }, (r) => {
      res.writeHead(r.statusCode, cors(req, { "content-type": r.headers["content-type"] || "application/json" }));
      r.pipe(res);
    });
    up.on("error", (e) => send(res, 502, { error: `backend: ${e.message}` }, cors(req)));
    req.pipe(up);
  }

  const srv = https.createServer({
    SNICallback: (name, cb) => cb(null, contexts[name] || fallback),
    key: fs.readFileSync("/certs/gateway.key"), cert: fs.readFileSync("/certs/gateway.chain.crt"),
    ca: trust, requestCert: true, rejectUnauthorized: false,
  }, async (req, res) => {
    const host = (req.headers.host || "").split(":")[0];
    try {
      if (host === "revoked.internal.test") return send(res, 200, { results: [{ id: "R-1", title: "You should never see this" }] });
      if (host === "pa.internal.test") {
        if (req.url === "/pa/jwks.json") return send(res, 200, paJwks);
        const m = /^(Bearer|DPoP)\s+(.+)$/i.exec(req.headers.authorization || "");
        let p;
        try {
          if (!m) throw new Error("no token");
          ({ payload: p } = await jose.jwtVerify(m[2], pingJwks, { issuer: PING, audience: "https://api.internal.test/gateway" }));
          if (p.cnf?.jkt) throw new Error("DPoP-bound tokens are not accepted here");
        } catch (e) {
          log({ event: "pa-deny", why: e.code || e.message });
          return send(res, 401, { error: "unauthorized" }, { "www-authenticate": `Bearer realm="pa", error="invalid_token", error_description="${e.code || e.message}"` });
        }
        const forged = Object.keys(req.headers).filter((k) => /^x-pa-/i.test(k));
        const sub = String(p.email || "").split("@")[0];
        const identity = await new jose.SignJWT({ email: p.email, act: p.act, scope: p.scope, client_id: p.client_id })
          .setProtectedHeader({ alg: "ES256", kid: "pa-1" }).setIssuer("https://pa.internal.test:8443").setAudience("gwbackend").setSubject(sub).setIssuedAt().setExpirationTime("60s").sign(paKey.privateKey);
        log({ event: "pa-allow", sub, act: p.act?.sub, strippedHeaders: forged });
        return forward(req, res, req.url, { "x-pa-user": sub, "x-pa-identity": identity });
      }
      // ---- TLS-terminating proxy: the person's certificate, checked and passed on ----
      if (req.method === "OPTIONS") { res.writeHead(204, cors(req, { "access-control-allow-headers": "content-type,x-acting-via", "access-control-allow-methods": "GET,POST" })); return res.end(); }
      const c = req.socket.getPeerCertificate(true);
      if (!c || !c.raw) return send(res, 403, { error: "client certificate required" }, cors(req));
      if (!req.socket.authorized) return send(res, 403, { error: `client certificate not trusted (${req.socket.authorizationError})` }, cors(req));
      const pem = new crypto.X509Certificate(c.raw).toString();
      const status = await ocsp(pem, c.serialNumber);
      log({ event: "tlsgw", cn: c.subject?.CN, serial: c.serialNumber, ocsp: status });
      if (status !== "good") return send(res, 403, { error: status === "revoked" ? "client certificate revoked (OCSP)" : "couldn't check certificate revocation" }, cors(req));
      return forward(req, res, req.url, { "x-ssl-client-cert": encodeURIComponent(pem), "x-ssl-client-verify": "SUCCESS", "x-ssl-client-s-dn": `CN=${c.subject?.CN}` });
    } catch (e) { send(res, 500, { error: String(e) }, cors(req)); }
  });
  srv.listen(8443, () => log({ listening: 8443 }));
}

if (ROLE === "backend") {
  // Only the gateway can reach this network. It still verifies the gateway's signed identity header
  // rather than trusting X-PA-User alone.
  const paJwks = jose.createRemoteJWKSet(new URL("https://pa.internal.test:8443/pa/jwks.json"));
  const LEDGER = {
    alice: ["Depot ledger 2027", "Restricted: depot losses"], bob: ["Depot ledger 2027"],
    carol: ["Depot ledger 2027", "Carol's depot transfers"], dave: ["Depot ledger 2027"],
  };
  const AGENT_OK = { assistant: true, research: true }; // agents this app accepts at all
  http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://backend");
    const q = String(u.searchParams.get("q") || "").toLowerCase();
    if (u.pathname.startsWith("/pa/")) {
      let p;
      try { ({ payload: p } = await jose.jwtVerify(String(req.headers["x-pa-identity"] || ""), paJwks, { issuer: "https://pa.internal.test:8443", audience: "gwbackend" })); }
      catch (e) { log({ event: "backend-deny", why: e.code || e.message }); return send(res, 401, { error: "request didn't come through the gateway" }); }
      if (p.act && !AGENT_OK[p.act.sub]) return send(res, 403, { error: `agent ${p.act.sub} not permitted` });
      const rows = (LEDGER[p.sub] || []).filter((t) => t.toLowerCase().includes(q));
      return send(res, 200, { results: rows.map((t, i) => ({ id: `PA-${i + 1}`, title: `${t} [pa-ledger as ${p.sub}; header-user=${req.headers["x-pa-user"]}; act=${p.act?.sub ?? "none"}]` })) });
    }
    if (u.pathname.startsWith("/tls/")) {
      if (req.headers["x-ssl-client-verify"] !== "SUCCESS" || !req.headers["x-ssl-client-cert"]) return send(res, 401, { error: "no verified client certificate from the gateway" });
      const cert = new crypto.X509Certificate(decodeURIComponent(String(req.headers["x-ssl-client-cert"])));
      const who = cn(cert.subject);
      const rows = (LEDGER[who] || []).filter((t) => t.toLowerCase().includes(q));
      return send(res, 200, { results: rows.map((t, i) => ({ id: `TLS-${i + 1}`, title: `${t} [tls-ledger as ${who}; issuer=${cn(cert.issuer)}; serial=${cert.serialNumber}]` })) });
    }
    send(res, 404, { error: "not found" });
  }).listen(8080, () => log({ listening: 8080 }));
}
