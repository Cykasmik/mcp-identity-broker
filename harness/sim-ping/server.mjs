// SIMULATED PingFederate-style authorization server (test double, not Ping Identity software),
// built on the open-source, OpenID-certified oidc-provider. Configured as a strict OAuth 2.1 /
// FAPI-leaning deployment: code flow only, PKCE required, PAR, DPoP with server nonces,
// private_key_jwt and tls_client_auth with certificate-bound tokens, rotating refresh tokens,
// JWT access tokens per resource (RFC 8707), token exchange (RFC 8693) and an Entra-style
// on-behalf-of grant, step-up via acr_values, account picker, password + TOTP + passkeys.
// Ping-style endpoint paths and port (9031).
// Stage 6 adds: CIBA with a simulated phone app (PingID-style push), the device flow, RFC 8693
// actor tokens (the AI agent named in an act claim, with per-agent policy), clients registered by
// jwks_uri (the broker's published keys, KMS-held) and by SPIFFE ID (tls_client_auth_san_uri), a
// public client, and an API that needs an extra scope for restricted records.
//
// Same process also serves:
//   https://api.internal.test:9443  resource APIs that validate DPoP / mTLS binding / acr
//   https://spa.internal.test:8446  a single-page app that keeps its token in sessionStorage
import express from "express";
import https from "node:https";
import fs from "node:fs";
import crypto from "node:crypto";
import { Provider, errors, interactionPolicy } from "oidc-provider";
import * as grants from "oidc-provider/lib/helpers/grants.js";
import * as jose from "jose";
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from "@simplewebauthn/server";

const ISSUER = "https://ping.internal.test:9031";
const KC_ISSUER = process.env.KC_ISSUER || "https://sso.internal.test:8443/realms/lab";
const BROKER_REDIRECT = "https://broker.lab.test/oauth/callback";
const BROKER_ISS = "https://broker.lab.test";
const BROKER_JWKS = `${BROKER_ISS}/.well-known/jwks.json`;
const CIBA = "urn:openid:params:grant-type:ciba";
const DEVICE = "urn:ietf:params:oauth:grant-type:device_code";
// Per-agent policy for actor tokens: which resources an agent may act on, and its clearance.
const AGENTS = { assistant: { clearance: "restricted" }, research: { clearance: "general" } };
const SPA_ORIGIN = "https://spa.internal.test:8446";
const API = "https://api.internal.test";
const tlsOpts = { key: fs.readFileSync("/certs/server.key"), cert: fs.readFileSync("/certs/server.crt"), ca: fs.readFileSync("/certs/ca.crt") };
const log = (o) => console.log(JSON.stringify({ at: new Date().toISOString(), ...o }));

// ---- people ---------------------------------------------------------------------------------
// TOTP seeds are fixed test values so the test can compute codes like an authenticator app.
const USERS = {
  alice: { email: "alice@lab.test", name: "Alice Lab", password: "alice-ping-password", totp: "alice-totp-seed-NOT-SECRET", passkeys: [] },
  bob: { email: "bob@lab.test", name: "Bob Lab", password: "bob-ping-password", totp: "bob-totp-seed-NOT-SECRET", passkeys: [] },
};
export function totp(seed, t = Date.now(), step = 30) {
  const ctr = Buffer.alloc(8);
  ctr.writeBigUInt64BE(BigInt(Math.floor(t / 1000 / step)));
  const h = crypto.createHmac("sha1", Buffer.from(seed)).update(ctr).digest();
  const o = h[h.length - 1] & 0xf;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
const totpOk = (seed, code) => [-1, 0, 1].some((w) => totp(seed, Date.now() + w * 30000) === String(code).trim());
const ACR_RANK = { pwd: 1, mfa: 2, phr: 3 };
const strongest = (vals) => (vals || "").split(" ").filter((v) => ACR_RANK[v]).sort((a, b) => ACR_RANK[b] - ACR_RANK[a])[0] || "pwd";

// ---- keys -----------------------------------------------------------------------------------
const rsa = await jose.generateKeyPair("RS256", { extractable: true });
const ec = await jose.generateKeyPair("ES256", { extractable: true });
const signing = [{ ...(await jose.exportJWK(rsa.privateKey)), kid: "ping-rs256", alg: "RS256", use: "sig" },
                 { ...(await jose.exportJWK(ec.privateKey)), kid: "ping-es256", alg: "ES256", use: "sig" }];
const publicJwks = { keys: [{ ...(await jose.exportJWK(rsa.publicKey)), kid: "ping-rs256", alg: "RS256", use: "sig" },
                            { ...(await jose.exportJWK(ec.publicKey)), kid: "ping-es256", alg: "ES256", use: "sig" }] };
const brokerPub = { ...(await jose.exportJWK(crypto.createPublicKey(fs.readFileSync("/certs/broker-jwt.pub")))), alg: "ES256", use: "sig", kid: "broker-jwt" };

async function findAccount(ctx, id) {
  return USERS[id] && { accountId: id, claims: async () => ({ sub: id, email: USERS[id].email, email_verified: true, name: USERS[id].name }) };
}

// ---- resource servers (RFC 8707) --------------------------------------------------------------
const RESOURCES = {
  [`${API}/records`]: { scope: "records.read", accessTokenFormat: "jwt", accessTokenTTL: 300, jwt: { sign: { alg: "ES256" } } },
  [`${API}/classic`]: { scope: "classic.read", accessTokenFormat: "jwt", accessTokenTTL: 20 },
  [`${API}/stepup`]: { scope: "stepup.read", accessTokenFormat: "jwt", accessTokenTTL: 300 },
  [`${API}/mtls`]: { scope: "mtls.read", accessTokenFormat: "jwt", accessTokenTTL: 300 },
  [`${API}/obo`]: { scope: "obo.read", accessTokenFormat: "jwt", accessTokenTTL: 300 },
  [`${API}/spa`]: { scope: "spa.read", accessTokenFormat: "jwt", accessTokenTTL: 300 },
  [`${API}/agent`]: { scope: "agent.read agent.restricted", accessTokenFormat: "jwt", accessTokenTTL: 300 },
  [`${API}/gateway`]: { scope: "gateway.read", accessTokenFormat: "jwt", accessTokenTTL: 300 },
  [`${API}/svid`]: { scope: "svid.read", accessTokenFormat: "jwt", accessTokenTTL: 300 },
};
const TE = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWTB = "urn:ietf:params:oauth:grant-type:jwt-bearer";

// Ping's "account chooser": honoured when a client sends prompt=select_account.
const policy = interactionPolicy.base();
policy.add(new interactionPolicy.Prompt({ name: "select_account", requestable: true }), 0);

const provider = new Provider(ISSUER, {
  clients: [
    { // The very best: PAR + private_key_jwt + DPoP-bound tokens, plus token exchange / OBO.
      client_id: "broker-best", token_endpoint_auth_method: "private_key_jwt", token_endpoint_auth_signing_alg: "ES256",
      jwks: { keys: [brokerPub] }, redirect_uris: [BROKER_REDIRECT], response_types: ["code"],
      grant_types: ["authorization_code", "refresh_token", TE, JWTB], require_pushed_authorization_requests: true,
      dpop_bound_access_tokens: true, scope: "openid offline_access email profile records.read stepup.read obo.read",
    },
    { // Workload certificate: tls_client_auth with certificate-bound access tokens (RFC 8705).
      client_id: "broker-mtls", token_endpoint_auth_method: "tls_client_auth", tls_client_auth_subject_dn: "CN=broker.internal.test",
      tls_client_certificate_bound_access_tokens: true, redirect_uris: [BROKER_REDIRECT], response_types: ["code"],
      grant_types: ["authorization_code", "refresh_token"], scope: "openid offline_access email mtls.read",
    },
    { // A classic confidential client: client_secret_basic, no PAR, no DPoP, short-lived tokens.
      client_id: "broker-classic", client_secret: "sim-classic-secret-NOT-REAL", token_endpoint_auth_method: "client_secret_basic",
      redirect_uris: [BROKER_REDIRECT], response_types: ["code"], grant_types: ["authorization_code", "refresh_token"],
      scope: "openid offline_access email classic.read",
    },
    { // An AI-agent broker registered by jwks_uri: its keys live in a KMS and rotate there; Ping
      // fetches them from the broker. Token exchange with actor tokens, CIBA (poll), device flow.
      client_id: "broker-agent", token_endpoint_auth_method: "private_key_jwt", token_endpoint_auth_signing_alg: "ES256",
      jwks_uri: BROKER_JWKS, redirect_uris: [BROKER_REDIRECT], response_types: ["code"],
      grant_types: ["authorization_code", "refresh_token", TE, CIBA, DEVICE], backchannel_token_delivery_mode: "poll",
      scope: "openid offline_access email agent.read agent.restricted gateway.read",
    },
    { // A workload identified by its SPIFFE ID (X.509-SVID from the issuing CA), not a subject DN.
      client_id: "broker-spiffe", token_endpoint_auth_method: "tls_client_auth", tls_client_auth_san_uri: "spiffe://lab.test/ns/ai/sa/mcp-identity-broker",
      tls_client_certificate_bound_access_tokens: true, redirect_uris: [BROKER_REDIRECT], response_types: ["code"],
      grant_types: ["authorization_code", "refresh_token"], scope: "openid offline_access email svid.read",
    },
    { // A public client (no secret at all): PKCE + DPoP is all that protects its tokens.
      client_id: "broker-public", token_endpoint_auth_method: "none", redirect_uris: [BROKER_REDIRECT], response_types: ["code"],
      grant_types: ["authorization_code", "refresh_token"], dpop_bound_access_tokens: true, scope: "openid offline_access email agent.read",
    },
    { // The single-page app: public client, PKCE.
      client_id: "spa", token_endpoint_auth_method: "none", redirect_uris: [`${SPA_ORIGIN}/`], response_types: ["code"],
      grant_types: ["authorization_code"], scope: "openid email spa.read",
    },
  ],
  jwks: { keys: signing },
  findAccount,
  // An enterprise IdP fetches internal jwks_uri / sector URLs: turn off the library's public-internet
  // SSRF guard (it refuses private addresses), as an on-premises deployment would.
  fetch: (url, options) => { delete options.dispatcher; return globalThis.fetch(url, options); },
  claims: { openid: ["sub"], email: ["email", "email_verified"], profile: ["name"] },
  scopes: ["openid", "offline_access", "email", "profile", "records.read", "classic.read", "stepup.read", "mtls.read", "obo.read", "spa.read", "agent.read", "agent.restricted", "gateway.read", "svid.read"],
  acrValues: ["pwd", "mfa", "phr"],
  responseTypes: ["code"],
  clientAuthMethods: ["none", "client_secret_basic", "client_secret_post", "private_key_jwt", "tls_client_auth"],
  pkce: { required: () => true },
  routes: {
    authorization: "/as/authorization.oauth2", token: "/as/token.oauth2", pushed_authorization_request: "/as/par.oauth2",
    revocation: "/as/revoke_token.oauth2", introspection: "/as/introspect.oauth2", jwks: "/pf/JWKS",
    userinfo: "/idp/userinfo.openid", end_session: "/idp/startSLO.ping",
  },
  interactions: { policy, url: (ctx, interaction) => `/interaction/${interaction.uid}` },
  cookies: { keys: ["sim-ping-cookie-key-NOT-SECRET"] },
  rotateRefreshToken: true,
  conformIdTokenClaims: false, // email in the ID token, as most enterprise IdPs are configured
  // Per-API token lifetimes (the classic API's are 20 s, to exercise refresh); refresh tokens by policy.
  issueRefreshToken: async (ctx, client, code) => client.grantTypeAllowed("refresh_token") && code.scopes.has("offline_access"),
  ttl: { AccessToken: (ctx, token) => token.resourceServer?.accessTokenTTL || 300, AuthorizationCode: 60, IdToken: 3600, RefreshToken: 86400, Grant: 86400, Session: 86400, Interaction: 900 },
  clientBasedCORS: (ctx, origin) => origin === SPA_ORIGIN,
  features: {
    devInteractions: { enabled: false },
    pushedAuthorizationRequests: { enabled: true },
    revocation: { enabled: true },
    introspection: { enabled: true },
    claimsParameter: { enabled: true },
    dPoP: { enabled: true, nonceSecret: crypto.randomBytes(32), requireNonce: () => true },
    mTLS: {
      enabled: true, tlsClientAuth: true, certificateBoundAccessTokens: true,
      getCertificate(ctx) {
        const c = ctx.req.socket.getPeerCertificate?.(true);
        return c && c.raw ? new crypto.X509Certificate(c.raw) : undefined;
      },
      certificateAuthorized: (ctx) => ctx.req.socket.authorized === true,
      certificateSubjectMatches: (ctx, property, expected) => {
        const c = ctx.req.socket.getPeerCertificate();
        if (property === "tls_client_auth_subject_dn") return String(c?.subject?.CN) === expected.replace(/^CN=/, "");
        if (property === "tls_client_auth_san_uri") return String(c?.subjectaltname || "").split(/,\s*/).includes(`URI:${expected}`);
        return false;
      },
    },
    deviceFlow: { enabled: true, charset: "digits", mask: "****-****" },
    ciba: {
      enabled: true, deliveryModes: ["poll"],
      processLoginHint: async (ctx, hint) => Object.keys(USERS).find((u) => USERS[u].email === String(hint).toLowerCase() || u === hint),
      verifyUserCode: async () => {},
      validateRequestContext: async () => {},
      // Ping shows a longer message than the spec's example limit.
      validateBindingMessage: async (ctx, m) => { if (m && !/^[\x20-\x7E]{1,140}$/.test(m)) throw new errors.InvalidBindingMessage("binding_message must be 1-140 printable characters"); },
      triggerAuthenticationDevice: async (ctx, request, account, client) => {
        (PHONE[account.accountId] ??= []).push({ id: request.jti, binding: request.params?.binding_message, client: client.clientId, scope: request.scope, at: Date.now() });
        log({ event: "ciba-push", user: account.accountId, client: client.clientId, binding: request.params?.binding_message });
      },
    },
    resourceIndicators: {
      enabled: true,
      defaultResource: (ctx, client, oneOf) => oneOf,
      useGrantedResource: () => true,
      getResourceServerInfo: (ctx, indicator) => {
        const r = RESOURCES[indicator];
        if (!r) throw new errors.InvalidTarget(`unknown resource ${indicator}`);
        return r;
      },
    },
  },
  extraTokenClaims: async (ctx, token) => {
    const e = ctx.oidc.entities;
    const src = e.AuthorizationCode || e.RefreshToken || e.BackchannelAuthenticationRequest || e.DeviceCode;
    const acr = ctx.oidc.teAcr || src?.acr;
    // Tokens say how they were obtained (gty), as Ping's token-exchange tokens do; actor tokens add act.
    const gty = ["obo", "token-exchange"].includes(token.gty) ? token.gty : e.BackchannelAuthenticationRequest ? "ciba" : e.DeviceCode ? "device" : undefined;
    return { acr, email: USERS[token.accountId]?.email, ...(gty ? { gty } : {}), ...(ctx.oidc.teAct ? { act: ctx.oidc.teAct } : {}) };
  },
});
provider.on("server_error", (ctx, e) => log({ event: "server_error", error: String(e?.stack || e) }));
provider.on("grant.error", (ctx, e) => log({ event: "grant.error", error: e.message, desc: e.error_description, detail: e.error_detail }));
provider.on("access_token.saved", (t) => log({ event: "access_token", client: t.clientId, user: t.accountId, gty: t.gty, dpop: !!t["x5t#S256"] || !!t.jkt, mtls: !!t["x5t#S256"] }));

// ---- token exchange (RFC 8693) and Entra-style on-behalf-of (jwt-bearer) ----------------------
// Ping trusts the corporate IdP (Keycloak in the lab) as a token processor: a valid access token
// from it, for a person Ping knows, can be exchanged for a token to one of Ping's resources.
const kcJwks = jose.createRemoteJWKSet(new URL(`${KC_ISSUER}/protocol/openid-connect/certs`), { cooldownDuration: 5000 });
const brokerJwks = jose.createRemoteJWKSet(new URL(BROKER_JWKS), { cooldownDuration: 5000 });
const PHONE = {}; // accountId -> pending CIBA requests shown on the person's phone
const LAST_KIDS = {};
async function exchange(ctx) {
  const p = ctx.oidc.params;
  const isObo = ctx.oidc.params.grant_type === JWTB;
  const subject = isObo ? p.assertion : p.subject_token;
  if (isObo && p.requested_token_use !== "on_behalf_of") throw new errors.InvalidRequest("requested_token_use must be on_behalf_of");
  if (!isObo && p.subject_token_type !== "urn:ietf:params:oauth:token-type:access_token")
    throw new errors.InvalidRequest("subject_token_type must be an access token");
  let claims;
  try { ({ payload: claims } = await jose.jwtVerify(subject, kcJwks, { issuer: KC_ISSUER })); }
  catch (e) { throw new errors.InvalidGrant(`subject token rejected: ${e.code || e.message}`); }
  const accountId = Object.keys(USERS).find((u) => USERS[u].email === claims.email);
  if (!accountId) throw new errors.InvalidGrant("subject is not a known person");
  const resource = p.resource || (p.audience && `${API}/${p.audience}`) || `${API}/obo`;
  const info = RESOURCES[resource];
  if (!info) throw new errors.InvalidTarget();
  let scope = (p.scope || info.scope).split(" ").filter((s) => info.scope.split(" ").includes(s)).join(" ");
  // RFC 8693 actor token: the AI agent acting for the person. Verified against the broker's
  // published keys; the agent's policy can only narrow what the person gets (never widen it).
  let act;
  if (p.actor_token) {
    if (p.actor_token_type !== "urn:ietf:params:oauth:token-type:jwt") throw new errors.InvalidRequest("actor_token_type must be jwt");
    let a;
    try { ({ payload: a } = await jose.jwtVerify(p.actor_token, brokerJwks, { issuer: BROKER_ISS, audience: ISSUER, maxTokenAge: 120 })); }
    catch (e) { throw new errors.InvalidGrant(`actor token rejected: ${e.code || e.message}`); }
    const policy = AGENTS[a.sub];
    if (!policy) throw new errors.InvalidGrant(`agent ${a.sub} is not registered`);
    if (policy.clearance !== "restricted") scope = scope.split(" ").filter((x) => !x.endsWith(".restricted")).join(" ");
    act = { sub: a.sub, iss: a.iss };
  }
  if (!scope) throw new errors.InvalidScope("no requested scope is allowed for that resource");

  const dPoP = await grants.validateDpop(provider, ctx);
  const certificate = grants.checkMtlsCert(provider, ctx);
  grants.checkDpopRequired(provider, ctx, dPoP);
  const grant = new provider.Grant({ accountId, clientId: ctx.oidc.client.clientId });
  grant.addResourceScope(resource, scope);
  await grant.save();
  ctx.oidc.entity("Grant", grant);
  ctx.oidc.entity("Account", await findAccount(ctx, accountId));
  ctx.oidc.teAcr = ACR_RANK[claims.acr] ? claims.acr : "pwd"; // the corporate IdP's acr "1" = a password sign-in
  ctx.oidc.teAct = act;
  // Test-only record of which keys the broker signed with (KMS rotation check).
  const kidOf = (t) => { try { return jose.decodeProtectedHeader(t).kid; } catch { return undefined; } };
  LAST_KIDS[ctx.oidc.client.clientId] = { assertion: kidOf(ctx.oidc.body?.client_assertion), actor: kidOf(p.actor_token), at: Date.now() };
  const token = new provider.AccessToken({ accountId, client: ctx.oidc.client, grantId: grant.jti, gty: isObo ? "obo" : "token-exchange" });
  token.resourceServer = new provider.ResourceServer(resource, info);
  token.scope = scope;
  if (certificate) token.setThumbprint("x5t", certificate);
  if (dPoP) token.setThumbprint("jkt", dPoP.thumbprint);
  ctx.oidc.entity("AccessToken", token);
  await grants.checkDpopReplay(provider, ctx, dPoP, ctx.oidc.client.clientId);
  const accessToken = await token.save();
  ctx.body = { ...grants.buildTokenResponse(provider, { accessToken, tokenType: token.tokenType, expiresIn: token.expiration, scope: token.scope }),
    issued_token_type: "urn:ietf:params:oauth:token-type:access_token" };
  log({ event: isObo ? "obo" : "token-exchange", user: accountId, resource, client: ctx.oidc.client.clientId, act: act?.sub, scope });
}
provider.registerGrantType(TE, exchange, ["audience", "resource", "scope", "requested_token_type", "subject_token", "subject_token_type", "actor_token", "actor_token_type"], ["audience", "resource"]);
provider.registerGrantType(JWTB, exchange, ["assertion", "scope", "resource", "requested_token_use"]);

// Validate the static clients at startup (oidc-provider only reports a bad one as invalid_client later).
for (const id of ["broker-best", "broker-mtls", "broker-classic", "broker-agent", "broker-spiffe", "broker-public", "spa"])
  provider.Client.find(id).catch((e) => log({ event: "client-invalid", id, why: e.error_description || e.message }));

// ---- sign-in pages (Ping-style policies: password, then TOTP or passkey when acr asks) ----------
const app = express();
const page = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>
<style>body{font:15px system-ui;background:#f3f5f8;display:grid;place-items:center;min-height:100vh;margin:0}form,.c{background:#fff;padding:26px;border-radius:12px;box-shadow:0 6px 24px rgba(0,0,0,.08);width:320px}
input,button{font:inherit;width:100%;box-sizing:border-box;padding:9px;margin:6px 0;border-radius:8px;border:1px solid #ccd}button{background:#b3111a;color:#fff;border:0}h1{font-size:18px}.e{color:#b3111a}</style></head>
<body>${body}</body></html>`;
const state = new Map(); // interaction uid -> { account, done: Set<"pwd"|"mfa"|"phr"> }
const st = (uid) => state.get(uid) ?? (state.set(uid, { done: new Set() }), state.get(uid));
const body = express.urlencoded({ extended: false });
const json = express.json();
app.use("/static/swa.js", (req, res) => res.type("js").send(fs.readFileSync("node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js")));

async function next(req, res, err = "") {
  const d = await provider.interactionDetails(req, res);
  const { uid, prompt, params } = d;
  if (prompt.name === "consent") {
    // Internal clients are pre-authorised (a common Ping setup): grant what was asked.
    let grant = d.grantId ? await provider.Grant.find(d.grantId) : new provider.Grant({ accountId: d.session.accountId, clientId: params.client_id });
    if (prompt.details.missingOIDCScope) grant.addOIDCScope(prompt.details.missingOIDCScope.join(" "));
    if (prompt.details.missingOIDCClaims) grant.addOIDCClaims(prompt.details.missingOIDCClaims);
    if (prompt.details.missingResourceScopes) for (const [ind, sc] of Object.entries(prompt.details.missingResourceScopes)) grant.addResourceScope(ind, sc.join(" "));
    return provider.interactionFinished(req, res, { consent: { grantId: await grant.save() } }, { mergeWithLastSubmission: true });
  }
  const s = st(uid);
  // What was asked for: acr_values, or an essential acr in the claims parameter.
  let wanted = String(params.acr_values || "");
  try { const c = JSON.parse(params.claims || "{}").id_token?.acr; if (c) wanted += ` ${(c.values || []).join(" ")} ${c.value || ""}`; } catch {}
  const need = strongest(wanted);
  if (String(params.prompt || "").includes("select_account") && !s.picked)
    return res.send(page("Choose an account", `<div class="c"><h1>Choose an account</h1>${Object.entries(USERS).map(([id, u]) =>
      `<form method="post" action="/interaction/${uid}/pick" style="box-shadow:none;padding:0;width:auto"><input type="hidden" name="u" value="${id}"><button id="pick-${id}">${u.email}</button></form>`).join("")}
      <form method="post" action="/interaction/${uid}/pick" style="box-shadow:none;padding:0;width:auto"><input type="hidden" name="u" value=""><button id="pick-other" style="background:#556">Use another account</button></form></div>`));
  if (!s.done.has("pwd"))
    return res.send(page("Sign on", `<form method="post" action="/interaction/${uid}/login"><h1>Sign on</h1><p class="e">${err}</p>
      <input name="username" id="username" placeholder="Username" value="${s.account ?? ""}" autofocus><input name="password" id="password" type="password" placeholder="Password"><button id="signon">Sign On</button></form>`));
  if (need === "mfa" && !s.done.has("mfa"))
    return res.send(page("Verify", `<form method="post" action="/interaction/${uid}/totp"><h1>Enter your passcode</h1><p class="e">${err}</p>
      <input name="code" id="code" inputmode="numeric" autocomplete="one-time-code" placeholder="6-digit code" autofocus><button id="verify">Verify</button></form>`));
  if (need === "phr" && !s.done.has("phr")) {
    const enrol = USERS[s.account].passkeys.length === 0;
    return res.send(page("Passkey", `<div class="c"><h1>${enrol ? "Set up a passkey" : "Use your passkey"}</h1><p class="e" id="err">${err}</p>
      <button id="passkey">${enrol ? "Create passkey" : "Sign in with passkey"}</button></div>
      <script src="/static/swa.js"></script><script>
      document.getElementById("passkey").onclick = async () => {
        try {
          const o = await (await fetch("/interaction/${uid}/webauthn/options", { method: "POST" })).json();
          const r = o.enrol ? await SimpleWebAuthnBrowser.startRegistration({ optionsJSON: o.options }) : await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON: o.options });
          const v = await (await fetch("/interaction/${uid}/webauthn/verify", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(r) })).json();
          if (v.ok) location.href = "/interaction/${uid}"; else document.getElementById("err").textContent = v.error;
        } catch (e) { document.getElementById("err").textContent = String(e); }
      };</script>`));
  }
  const acr = s.done.has("phr") ? "phr" : s.done.has("mfa") ? "mfa" : "pwd";
  const amr = ["pwd", ...(s.done.has("mfa") ? ["otp", "mfa"] : []), ...(s.done.has("phr") ? ["hwk", "mfa"] : [])];
  state.delete(uid);
  log({ event: "login", user: s.account, acr, client: params.client_id });
  return provider.interactionFinished(req, res, { ...(s.picked ? { select_account: {} } : {}), login: { accountId: s.account, acr, amr, remember: true } }, { mergeWithLastSubmission: false });
}
app.get("/interaction/:uid", (req, res, n) => next(req, res).catch(n));
app.post("/interaction/:uid/pick", body, async (req, res, n) => { try { const d = await provider.interactionDetails(req, res); const s = st(d.uid); s.picked = true; s.account = req.body.u || undefined; await next(req, res); } catch (e) { n(e); } });
app.post("/interaction/:uid/login", body, async (req, res, n) => {
  try {
    const d = await provider.interactionDetails(req, res);
    const u = USERS[req.body.username];
    if (!u || u.password !== req.body.password) return next(req, res, "Incorrect username or password.");
    const s = st(d.uid); s.account = req.body.username; s.done.add("pwd");
    await next(req, res);
  } catch (e) { n(e); }
});
app.post("/interaction/:uid/totp", body, async (req, res, n) => {
  try {
    const d = await provider.interactionDetails(req, res);
    const s = st(d.uid);
    if (!totpOk(USERS[s.account].totp, req.body.code)) return next(req, res, "That code didn't work.");
    s.done.add("mfa");
    await next(req, res);
  } catch (e) { n(e); }
});
const RP = { rpID: "ping.internal.test", origin: ISSUER };
app.post("/interaction/:uid/webauthn/options", async (req, res, n) => {
  try {
    const d = await provider.interactionDetails(req, res);
    const s = st(d.uid);
    const u = USERS[s.account];
    const enrol = u.passkeys.length === 0;
    s.webauthn = enrol
      ? await generateRegistrationOptions({ rpName: "SIMULATED Ping", rpID: RP.rpID, userName: u.email, attestationType: "none", authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" } })
      : await generateAuthenticationOptions({ rpID: RP.rpID, allowCredentials: u.passkeys.map((p) => ({ id: p.id })), userVerification: "preferred" });
    s.enrol = enrol;
    res.json({ enrol, options: s.webauthn });
  } catch (e) { n(e); }
});
app.post("/interaction/:uid/webauthn/verify", json, async (req, res) => {
  try {
    const d = await provider.interactionDetails(req, res);
    const s = st(d.uid);
    const u = USERS[s.account];
    if (s.enrol) {
      const v = await verifyRegistrationResponse({ response: req.body, expectedChallenge: s.webauthn.challenge, expectedOrigin: RP.origin, expectedRPID: RP.rpID });
      if (!v.verified) return res.json({ ok: false, error: "passkey not verified" });
      u.passkeys.push({ id: v.registrationInfo.credential.id, publicKey: v.registrationInfo.credential.publicKey, counter: v.registrationInfo.credential.counter });
    } else {
      const pk = u.passkeys.find((p) => p.id === req.body.id);
      if (!pk) return res.json({ ok: false, error: "unknown passkey" });
      const v = await verifyAuthenticationResponse({ response: req.body, expectedChallenge: s.webauthn.challenge, expectedOrigin: RP.origin, expectedRPID: RP.rpID, credential: pk });
      if (!v.verified) return res.json({ ok: false, error: "passkey not verified" });
      pk.counter = v.authenticationInfo.newCounter;
    }
    s.done.add("phr");
    log({ event: "passkey", user: s.account, enrol: s.enrol });
    res.json({ ok: true });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});
// ---- the person's phone (PingID-style push app), for CIBA ------------------------------------------
// The "app" signs in as the person (Basic, their Ping password) and sees only their own requests.
const phoneUser = (req) => {
  const [u, pw] = Buffer.from(String(req.headers.authorization || "").replace(/^Basic\s+/i, ""), "base64").toString().split(":");
  return USERS[u]?.password === pw ? u : null;
};
app.get("/mobile/pending", (req, res) => {
  const u = phoneUser(req);
  if (!u) return res.status(401).json({ error: "unauthorized" });
  res.json({ requests: (PHONE[u] || []).map(({ id, binding, client, at }) => ({ id, binding, client, at })) });
});
app.post("/mobile/:decision(approve|deny)/:id", async (req, res, n) => {
  try {
    const u = phoneUser(req);
    if (!u) return res.status(401).json({ error: "unauthorized" });
    const i = (PHONE[u] || []).findIndex((r) => r.id === req.params.id);
    if (i < 0) return res.status(404).json({ error: "no such request" });
    const [r] = PHONE[u].splice(i, 1);
    const request = await provider.BackchannelAuthenticationRequest.find(r.id);
    if (!request) return res.status(410).json({ error: "expired" });
    if (req.params.decision === "deny") await provider.backchannelResult(request, new errors.AccessDenied("the person declined on their phone"));
    else {
      const grant = new provider.Grant({ accountId: u, clientId: request.clientId });
      grant.addOIDCScope([...request.scopes].filter((s) => ["openid", "email", "offline_access", "profile"].includes(s)).join(" ") || "openid");
      grant.addOIDCClaims(["email"]);
      if (request.resource) for (const ind of [request.resource].flat()) grant.addResourceScope(ind, RESOURCES[ind]?.scope ?? "");
      await grant.save();
      await provider.backchannelResult(request, grant, { acr: "mfa", amr: ["mfa", "swk"], authTime: Math.floor(Date.now() / 1000) });
    }
    log({ event: "ciba-answer", user: u, decision: req.params.decision, binding: r.binding });
    res.json({ ok: true });
  } catch (e) { n(e); }
});
app.use(provider.callback());
https.createServer({ ...tlsOpts, requestCert: true, rejectUnauthorized: false }, app).listen(9031, () => log({ event: "listening", what: "authorization server", port: 9031 }));

// ---- resource APIs ------------------------------------------------------------------------------
const localJwks = jose.createLocalJWKSet(publicJwks);
const seenJti = new Set();
const b64sha = (s) => crypto.createHash("sha256").update(s).digest("base64url");
async function authorize(req, resource, { acr } = {}) {
  const m = /^(Bearer|DPoP)\s+(.+)$/i.exec(req.headers.authorization || "");
  if (!m) return { status: 401, www: `Bearer realm="${resource}"` };
  let payload;
  try { ({ payload } = await jose.jwtVerify(m[2], localJwks, { issuer: ISSUER, audience: resource })); }
  catch (e) { return { status: 401, www: `Bearer error="invalid_token", error_description="${e.code || "invalid"}"` }; }
  if (payload.cnf?.jkt) {
    if (m[1].toLowerCase() !== "dpop") return { status: 401, www: `DPoP error="invalid_token", error_description="DPoP-bound token sent as Bearer"` };
    const proof = req.headers.dpop;
    if (!proof) return { status: 401, www: `DPoP error="invalid_dpop_proof", error_description="missing proof"` };
    try {
      const { payload: pp, protectedHeader } = await jose.jwtVerify(proof, jose.EmbeddedJWK, { typ: "dpop+jwt", maxTokenAge: 300 });
      const htu = `https://${req.headers.host}${req.path}`;
      if (pp.htm !== req.method || pp.htu !== htu) throw new Error(`htm/htu mismatch (${pp.htm} ${pp.htu} vs ${req.method} ${htu})`);
      if (pp.ath !== b64sha(m[2])) throw new Error("ath mismatch");
      if (await jose.calculateJwkThumbprint(protectedHeader.jwk) !== payload.cnf.jkt) throw new Error("key is not the one the token is bound to");
      if (seenJti.has(pp.jti)) throw new Error("proof replayed");
      seenJti.add(pp.jti);
    } catch (e) { return { status: 401, www: `DPoP error="invalid_dpop_proof", error_description="${e.message}"` }; }
  }
  if (payload.cnf?.["x5t#S256"]) {
    const raw = req.socket.getPeerCertificate()?.raw;
    if (!raw || crypto.createHash("sha256").update(raw).digest("base64url") !== payload.cnf["x5t#S256"])
      return { status: 401, www: `Bearer error="invalid_token", error_description="certificate-bound token without the bound certificate"` };
  }
  if (acr && (ACR_RANK[payload.acr] || 0) < ACR_RANK[acr])
    return { status: 401, www: `Bearer error="insufficient_user_authentication", error_description="A stronger sign-in is required", acr_values="${acr}"` };
  return { payload };
}
const api = express();
api.use((req, res, n) => {
  if (req.headers.origin === SPA_ORIGIN) { res.set("access-control-allow-origin", SPA_ORIGIN); res.set("access-control-allow-headers", "authorization"); res.set("vary", "Origin"); }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  n();
});
const DATA = { alice: ["Fleet plan 2027", "Restricted: incident review"], bob: ["Fleet plan 2027"] };
api.get("/debug/kids", (req, res) => res.json(LAST_KIDS)); // test-only
// The agent API grants the intersection: what the person may see AND what the acting agent may see.
api.get("/agent/:op(search|item)/:id?", async (req, res) => {
  const a = await authorize(req, `${API}/agent`);
  if (a.status) return res.status(a.status).set("www-authenticate", a.www).json({ error: "unauthorized" });
  const p = a.payload, act = p.act?.sub;
  if (act && !AGENTS[act]) return res.status(403).json({ error: `agent ${act} not permitted` });
  const agentSees = (t) => !act || !/^Restricted/.test(t) || AGENTS[act].clearance === "restricted";
  const rows = (DATA[p.sub] || []).map((t, i) => ({ t, id: `AGENT-${i + 1}` })).filter((r) => agentSees(r.t));
  const bound = p.cnf?.jkt ? "dpop" : p.cnf?.["x5t#S256"] ? "mtls" : "bearer";
  const tag = `[agent-api; as ${p.sub}; act=${act ?? "none"}; gty=${p.gty ?? "code"}; bound=${bound}; scope=${p.scope}]`;
  log({ event: "api", path: "agent", sub: p.sub, act, scope: p.scope });
  if (req.params.op === "search") return res.json({ results: rows.filter((r) => r.t.toLowerCase().includes(String(req.query.q || "").toLowerCase())).map((r) => ({ id: r.id, title: `${r.t} ${tag}` })) });
  // Look the record up among the person's own (the person's entitlement), then apply the scope rule, then the
  // agent's clearance. Restricted records need an extra scope (RFC 6750 insufficient_scope says which); an agent
  // without clearance never gets that scope from the token endpoint, so it stops there.
  const r = (DATA[p.sub] || []).map((t, i) => ({ t, id: `AGENT-${i + 1}` })).find((x) => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: "not found" });
  if (/^Restricted/.test(r.t) && !String(p.scope).split(" ").includes("agent.restricted"))
    return res.status(403).set("www-authenticate", `Bearer error="insufficient_scope", error_description="restricted record", scope="agent.read agent.restricted"`).json({ error: "insufficient_scope" });
  if (!agentSees(r.t)) return res.status(404).json({ error: "not found" });
  res.json({ id: r.id, title: r.t, body: `Detail of ${r.t} for ${p.sub} ${tag}` });
});
for (const [path, opts] of [["records", {}], ["classic", {}], ["stepup", { acr: "phr" }], ["mtls", {}], ["obo", {}], ["spa", {}], ["svid", {}]]) {
  const resource = `${API}/${path}`;
  api.get(`/${path}/search`, async (req, res) => {
    const a = await authorize(req, resource, opts);
    log({ event: "api", path, ok: !a.status, sub: a.payload?.sub, acr: a.payload?.acr, gty: a.payload?.gty, why: a.www });
    if (a.status) return res.status(a.status).set("www-authenticate", a.www).json({ error: "unauthorized" });
    const rows = (DATA[a.payload.sub] || []).filter((t) => t.toLowerCase().includes(String(req.query.q || "").toLowerCase()));
    const bound = a.payload.cnf?.jkt ? "dpop" : a.payload.cnf?.["x5t#S256"] ? `mtls:${a.payload.cnf["x5t#S256"].slice(0, 8)}` : "bearer";
    res.json({ results: rows.map((t, i) => ({ id: `${path.toUpperCase()}-${i + 1}`, title: `${t} [${path}; as ${a.payload.sub}; acr=${a.payload.acr}; bound=${bound}; gty=${a.payload.gty ?? "code"}; iat=${a.payload.iat}]` })) });
  });
  api.get(`/${path}/item/:id`, async (req, res) => {
    const a = await authorize(req, resource, opts);
    if (a.status) return res.status(a.status).set("www-authenticate", a.www).json({ error: "unauthorized" });
    res.json({ id: req.params.id, title: `${path} item ${req.params.id}`, body: `Detail of ${req.params.id} for ${a.payload.sub}` });
  });
}
// An API that trusts the corporate IdP directly (Keycloak), for tokens with its audience: what a
// broker gets from Keycloak's own standard token exchange.
api.get("/kcapi/search", async (req, res) => {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || "");
  try {
    if (!m) throw new Error("no token");
    const { payload } = await jose.jwtVerify(m[1], kcJwks, { issuer: KC_ISSUER, audience: "kc-records-api" });
    const who = Object.keys(USERS).find((u) => USERS[u].email === payload.email);
    log({ event: "api", path: "kcapi", ok: true, sub: who, azp: payload.azp });
    const rows = (DATA[who] || []).filter((t) => t.toLowerCase().includes(String(req.query.q || "").toLowerCase()));
    res.json({ results: rows.map((t, i) => ({ id: `KC-${i + 1}`, title: `${t} [kcapi; as ${who}; azp=${payload.azp}]` })) });
  } catch (e) {
    log({ event: "api", path: "kcapi", ok: false, why: e.code || e.message });
    res.status(401).set("www-authenticate", `Bearer error="invalid_token", error_description="${e.code || e.message}"`).json({ error: "unauthorized" });
  }
});
https.createServer({ ...tlsOpts, requestCert: true, rejectUnauthorized: false }, api).listen(9443, () => log({ event: "listening", what: "resource APIs", port: 9443 }));

// ---- the single-page app ---------------------------------------------------------------------------
// Signs in with Ping (public client + PKCE), keeps its access token in sessionStorage (like MSAL.js),
// and calls its API with Authorization: Bearer. Cookies play no part in its API calls.
const spa = express();
spa.get("/", (req, res) => res.type("html").send(`<!doctype html><html><head><title>Fleet SPA</title></head><body><h1>Fleet SPA</h1><div id="out">loading</div><script>
const AS = ${JSON.stringify(ISSUER)}, API = "https://api.internal.test:9443/spa/search?q=fleet", RES = ${JSON.stringify(`${API}/spa`)};
const KEY = "msal.spa.accesstoken." + RES;
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
(async () => {
  const q = new URLSearchParams(location.search);
  if (q.get("code")) {
    const r = await fetch(AS + "/as/token.oauth2", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code: q.get("code"), redirect_uri: location.origin + "/", client_id: "spa", code_verifier: sessionStorage.getItem("pkce"), resource: RES }) });
    const t = await r.json();
    sessionStorage.setItem(KEY, JSON.stringify({ credentialType: "AccessToken", secret: t.access_token, expiresOn: Math.floor(Date.now() / 1000) + t.expires_in }));
    history.replaceState(null, "", "/");
  }
  const cached = JSON.parse(sessionStorage.getItem(KEY) || "null");
  if (!cached || cached.expiresOn < Date.now() / 1000 + 30) {
    const v = b64(crypto.getRandomValues(new Uint8Array(32)));
    sessionStorage.setItem("pkce", v);
    const c = b64(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v)));
    location.href = AS + "/as/authorization.oauth2?" + new URLSearchParams({ client_id: "spa", response_type: "code", redirect_uri: location.origin + "/", scope: "openid email spa.read", code_challenge: c, code_challenge_method: "S256", resource: RES });
    return;
  }
  const d = await (await fetch(API, { headers: { authorization: "Bearer " + cached.secret } })).json();
  document.getElementById("out").textContent = JSON.stringify(d);
})();
</script></body></html>`));
https.createServer(tlsOpts, spa).listen(8446, () => log({ event: "listening", what: "spa", port: 8446 }));
