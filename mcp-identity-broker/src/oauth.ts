import { createPrivateKey, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Express, Request, Response as ExResponse } from "express";
import * as oc from "openid-client";
import type { AppConfig, OAuthConfig } from "./config.js";
import { esc, page, type Tickets } from "./connect.js";
import { BrokerError } from "./errors.js";
import { fetchFor } from "./httpx.js";
import type { Vault } from "./vault.js";

/**
 * OAuth 2.x / OIDC for apps behind an authorization server, acting as the person:
 *
 *   1. token exchange (RFC 8693, or Entra-style on-behalf-of) from the person's LibreChat sign-in:
 *      no prompt at all, when the AS trusts the corporate IdP;
 *   2. the person's own stored grant (refresh token, rotated on use);
 *   3. a connect link: authorization code + PKCE, through PAR when offered, DPoP-bound when
 *      offered, private_key_jwt / tls_client_auth / client secret / public client.
 *
 * Step-up (RFC 9470): when the API answers insufficient_user_authentication, the person gets a
 * link that asks the AS for the stronger sign-in (acr_values + essential acr claim).
 */
type StoredGrant = {
  access: string; refresh?: string; exp: number; iat?: number; type: "dpop" | "bearer";
  dpop?: { pub: JsonWebKey; priv: JsonWebKey }; acr?: string; scope?: string; at: string;
};
type Pending = { user: string; app: string; verifier: string; nonce?: string; dpop?: CryptoKeyPair; acr?: string; exp: number };
type Cached = { access: string; exp: number; iat?: number; type: "dpop" | "bearer"; dpop?: CryptoKeyPair };

/** Renew a little before expiry: 30 s, or a quarter of the token's life if it's short-lived. */
const fresh = (t: { exp: number; iat?: number }) => t.exp - Math.min(30, Math.max(1, Math.floor((t.exp - (t.iat ?? t.exp - 120)) / 4))) > now();

const subtle = webcrypto.subtle as unknown as SubtleCrypto;
const slot = (app: string) => `oauth:${app}`;
const now = () => Math.floor(Date.now() / 1000);

export class OAuthManager {
  private readonly configs = new Map<string, Promise<oc.Configuration>>();
  private readonly pending = new Map<string, Pending>();
  private readonly exchanged = new Map<string, Cached>();
  private readonly refreshing = new Map<string, Promise<StoredGrant>>();

  constructor(private readonly apps: Record<string, AppConfig>, private readonly vault: Vault, private readonly tickets: Tickets,
              private readonly onConnected: (user: string, app: string) => void) {}

  private get redirectUri() { return `${this.tickets.publicUrl}/oauth/callback`; }

  // ---- client configuration ----------------------------------------------------------------
  private config(app: AppConfig): Promise<oc.Configuration> {
    let p = this.configs.get(app.name);
    if (!p) {
      p = this.build(app).catch((e) => { this.configs.delete(app.name); throw e; });
      this.configs.set(app.name, p);
    }
    return p;
  }

  private async build(app: AppConfig): Promise<oc.Configuration> {
    const o = app.oauth!;
    const auth = clientAuth(app.name, o);
    const metadata: Partial<oc.ClientMetadata> = { redirect_uris: [this.redirectUri] };
    const f = fetchFor(app) as unknown as oc.CustomFetch;
    let cfg: oc.Configuration;
    if (o.issuer) {
      try {
        cfg = await oc.discovery(new URL(o.issuer), o.clientId, metadata, auth, { [oc.customFetch]: f, timeout: 10 });
      } catch (e) {
        if (!(o.authorizationEndpoint && o.tokenEndpoint)) throw new BrokerError("unreachable", `${title(app)}: couldn't read the sign-in server's discovery document (${(e as Error).message}).`, app.name);
        cfg = manual(app, o, metadata, auth); // discovery broken or blocked: use the configured endpoints
      }
    } else cfg = manual(app, o, metadata, auth);
    cfg[oc.customFetch] = f;
    return cfg;
  }

  private async usesDpop(app: AppConfig): Promise<boolean> {
    const o = app.oauth!;
    if (o.dpop === "never") return false;
    if (o.dpop === "always") return true;
    // Certificate-bound already (RFC 8705): servers refuse two proof-of-possession methods at once.
    if (o.clientAuth === "tls_client_auth" || app.tls) return false;
    return !!(await this.config(app)).serverMetadata().dpop_signing_alg_values_supported?.length;
  }

  // ---- getting a token for a call --------------------------------------------------------------
  /** A usable token for this person and app, or a classified error saying what they must do. */
  async token(user: string, app: AppConfig, subjectToken: string | undefined): Promise<Cached> {
    const o = app.oauth!;
    if (o.exchange) {
      try {
        return await this.exchange(user, app, subjectToken);
      } catch (e) {
        if (!o.exchange.fallback || !o.interactive) throw e;
        log("exchange-fallback", { user, app: app.name, why: (e as Error).message });
      }
    }
    const g = this.vault.get<StoredGrant>(user, slot(app.name));
    if (!g) throw this.connectError(user, app, "not_connected");
    if (fresh(g)) return await this.live(g);
    return await this.live(await this.refresh(user, app, g));
  }

  private async live(g: StoredGrant): Promise<Cached> {
    const dpop = g.dpop ? await importPair(g.dpop) : undefined;
    return { access: g.access, exp: g.exp, type: g.type, dpop };
  }

  /** Refresh once per person/app at a time: rotating refresh tokens break if two calls race. */
  async refresh(user: string, app: AppConfig, g: StoredGrant): Promise<StoredGrant> {
    const key = `${user}\0${app.name}`;
    const busy = this.refreshing.get(key);
    if (busy) return busy;
    const p = (async () => {
      if (!g.refresh) throw this.connectError(user, app, "expired");
      const cfg = await this.config(app);
      const pair = g.dpop ? await importPair(g.dpop) : undefined;
      try {
        const t = await oc.refreshTokenGrant(cfg, g.refresh, params(app.oauth!, false), pair ? { DPoP: oc.getDPoPHandle(cfg, pair) } : undefined);
        const next = this.store(user, app, t, g.dpop, g.acr);
        log("oauth-refresh", { user, app: app.name, rotated: !!t.refresh_token && t.refresh_token !== g.refresh });
        return next;
      } catch (e) {
        log("oauth-refresh-failed", { user, app: app.name, error: errText(e) });
        if (isGrantGone(e)) { this.vault.delete(user, slot(app.name)); throw this.connectError(user, app, "expired"); }
        throw new BrokerError("unreachable", `${title(app)}: couldn't renew your sign-in (${errText(e)}).`, app.name);
      }
    })().finally(() => this.refreshing.delete(key));
    this.refreshing.set(key, p);
    return p;
  }

  private store(user: string, app: AppConfig, t: oc.TokenEndpointResponse, dpop?: StoredGrant["dpop"], acr?: string): StoredGrant {
    const prev = this.vault.get<StoredGrant>(user, slot(app.name));
    const g: StoredGrant = {
      access: t.access_token,
      refresh: t.refresh_token ?? prev?.refresh, // a server that doesn't rotate keeps the old one valid
      exp: now() + (t.expires_in ?? 300), iat: now(),
      type: String(t.token_type).toLowerCase() === "dpop" ? "dpop" : "bearer",
      dpop, acr: jwtClaim(t.access_token, "acr") ?? acr, scope: t.scope, at: new Date().toISOString(),
    };
    this.vault.set(user, slot(app.name), g);
    return g;
  }

  /** RFC 8693 token exchange or Entra-style OBO, with the person's LibreChat token as the subject. */
  private async exchange(user: string, app: AppConfig, subject: string | undefined): Promise<Cached> {
    const key = `${user}\0${app.name}`;
    const hit = this.exchanged.get(key);
    if (hit && fresh(hit)) return hit;
    const x = app.oauth!.exchange!;
    if (!subject) throw new BrokerError("config", `${title(app)}: no LibreChat sign-in token to exchange.`, app.name);
    const cfg = await this.config(app);
    const pair = (await this.usesDpop(app)) ? await oc.randomDPoPKeyPair("ES256") : undefined;
    const opts = pair ? { DPoP: oc.getDPoPHandle(cfg, pair) } : undefined;
    const p: Record<string, string> = {};
    if (x.scope ?? app.oauth!.scope) p.scope = x.scope ?? app.oauth!.scope;
    if (x.resource ?? app.oauth!.resource) p.resource = (x.resource ?? app.oauth!.resource)!;
    if (x.audience ?? app.oauth!.audience) p.audience = (x.audience ?? app.oauth!.audience)!;
    let t: oc.TokenEndpointResponse;
    try {
      t = x.style === "obo"
        ? await oc.genericGrantRequest(cfg, "urn:ietf:params:oauth:grant-type:jwt-bearer", { ...p, assertion: subject, requested_token_use: "on_behalf_of" }, opts)
        : await oc.genericGrantRequest(cfg, "urn:ietf:params:oauth:grant-type:token-exchange", {
            ...p, subject_token: subject, subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
            requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
          }, opts);
    } catch (e) {
      log("exchange-failed", { user, app: app.name, error: errText(e) });
      throw new BrokerError("denied", `${title(app)} wouldn't exchange your LibreChat sign-in for access (${errText(e)}).`, app.name);
    }
    const c: Cached = { access: t.access_token, exp: now() + (t.expires_in ?? 300), iat: now(), type: String(t.token_type).toLowerCase() === "dpop" ? "dpop" : "bearer", dpop: pair };
    // Never cache past the subject token's own life: the person signing out of LibreChat ends it.
    const subjExp = Number(jwtClaim(subject, "exp"));
    if (Number.isFinite(subjExp) && subjExp < c.exp) c.exp = subjExp;
    this.exchanged.set(key, c);
    log("exchange", { user, app: app.name, style: x.style, dpop: !!pair });
    return c;
  }

  /** Call the app's API with the token (DPoP proofs, nonce retries and mTLS handled here). */
  async fetch(user: string, app: AppConfig, tok: Cached, url: string, method: string, headers: Record<string, string>, body?: string): Promise<Response> {
    const cfg = await this.config(app);
    const h = new Headers(headers);
    const opts = tok.type === "dpop" && tok.dpop ? { DPoP: oc.getDPoPHandle(cfg, tok.dpop) } : undefined;
    try {
      return await oc.fetchProtectedResource(cfg, tok.access, new URL(url), method, body, h, opts);
    } catch (e) {
      // A 401 with a challenge comes back as an error; hand its (unread) response to the caller.
      const r = (e as { response?: Response }).response;
      if (r) return r;
      throw e;
    }
  }

  /** The API refused the stored access token: make the next call refresh it first. */
  async expire(user: string, app: AppConfig): Promise<void> {
    const g = this.vault.get<StoredGrant>(user, slot(app.name));
    if (g && g.exp > 0) this.vault.set(user, slot(app.name), { ...g, exp: 0 });
  }

  forget(user: string, app: string, why: "invalid" | "revoked") {
    this.exchanged.delete(`${user}\0${app}`);
    if (why === "revoked") this.vault.delete(user, slot(app));
  }

  /** Revoke at the server (best effort) and forget: used when the person withdraws consent. */
  async disconnect(user: string, app: AppConfig): Promise<void> {
    const g = this.vault.get<StoredGrant>(user, slot(app.name));
    this.forget(user, app.name, "revoked");
    if (!g?.refresh) return;
    try {
      const cfg = await this.config(app);
      if (cfg.serverMetadata().revocation_endpoint) await oc.tokenRevocation(cfg, g.refresh, { token_type_hint: "refresh_token" });
      log("oauth-revoked", { user, app: app.name });
    } catch (e) { log("oauth-revoke-failed", { user, app: app.name, error: errText(e) }); }
  }

  status(user: string, app: AppConfig): string {
    if (app.oauth?.exchange) return "automatic (token exchange from your LibreChat sign-in)";
    const g = this.vault.get<StoredGrant>(user, slot(app.name));
    return g ? `connected${g.acr ? ` (sign-in strength ${g.acr})` : ""}` : "not connected";
  }

  connectError(user: string, app: AppConfig, why: "not_connected" | "expired" | "step_up", acr?: string): BrokerError {
    if (!app.oauth!.interactive)
      return new BrokerError("denied", `${title(app)} can only be used through automatic sign-in, and that didn't work.`, app.name);
    const url = this.tickets.issue(user, app, why, acr);
    const msg = why === "step_up"
      ? `${title(app)} needs a stronger sign-in for this (${acr}). Open this link to confirm it's you, then ask again: ${url}`
      : why === "expired"
        ? `Your connection to ${title(app)} has ended. Open this link to reconnect, then ask again: ${url}`
        : `${title(app)} isn't connected yet. Open this link to sign in to it as you, then ask again: ${url}`;
    return new BrokerError(why === "step_up" ? "step_up_required" : "connect_required", msg, app.name, { connectUrl: url, acr });
  }

  // ---- the person's browser: start and finish a sign-in ----------------------------------------
  routes(web: Express): void {
    web.get("/oauth/start/:ticket", (req, res) => void this.start(req, res).catch((e) => fail(res, e)));
    web.get("/oauth/callback", (req, res) => void this.callback(req, res).catch((e) => fail(res, e)));
  }

  private async start(req: Request, res: ExResponse) {
    const t = this.tickets.take(String(req.params.ticket));
    const app = t && this.apps[t.app];
    if (!t || !app?.oauth) return void res.status(410).type("html").send(page("Link expired", `<h1>This link has expired</h1><p>Ask the assistant again to get a fresh one.</p>`));
    const o = app.oauth;
    const cfg = await this.config(app);
    const meta = cfg.serverMetadata();
    const verifier = oc.randomPKCECodeVerifier();
    const state = oc.randomState();
    const pv: Pending = { user: t.user, app: app.name, verifier, acr: t.acr ?? o.acr, exp: Date.now() + 10 * 60_000 };
    const p: Record<string, string> = {
      redirect_uri: this.redirectUri, scope: o.scope, state,
      code_challenge: await oc.calculatePKCECodeChallenge(verifier), code_challenge_method: "S256",
      ...params(o, true),
    };
    if (/\bopenid\b/.test(o.scope)) { pv.nonce = oc.randomNonce(); p.nonce = pv.nonce; }
    if (pv.acr) {
      // acr_values is only a hint a server may satisfy from an existing session; an essential acr
      // claim isn't. Servers that read both let acr_values win, so send one or the other.
      if (meta.claims_parameter_supported) p.claims = JSON.stringify({ id_token: { acr: { essential: true, values: pv.acr.split(" ") } } });
      else p.acr_values = pv.acr;
    }
    // OIDC servers drop offline_access (no refresh token) unless the request also says prompt=consent.
    const prompts = new Set((o.prompt ?? "").split(" ").filter(Boolean));
    if (/\bopenid\b/.test(o.scope) && /\boffline_access\b/.test(o.scope)) prompts.add("consent");
    if (prompts.size) p.prompt = [...prompts].join(" ");
    if (t.reason === "step_up") p.max_age = "0";
    if (await this.usesDpop(app)) pv.dpop = await oc.randomDPoPKeyPair("ES256", { extractable: true });
    const usePar = o.par === "always" || (o.par === "auto" && !!meta.pushed_authorization_request_endpoint);
    const url = usePar
      ? await oc.buildAuthorizationUrlWithPAR(cfg, p, pv.dpop ? { DPoP: oc.getDPoPHandle(cfg, pv.dpop) } : undefined)
      : oc.buildAuthorizationUrl(cfg, p);
    this.sweep();
    this.pending.set(state, pv);
    log("oauth-start", { user: t.user, app: app.name, par: usePar, dpop: !!pv.dpop, acr: pv.acr });
    res.redirect(302, url.toString());
  }

  private async callback(req: Request, res: ExResponse) {
    const q = new URL(req.originalUrl, this.tickets.publicUrl);
    const state = q.searchParams.get("state") ?? "";
    const pv = this.pending.get(state);
    this.pending.delete(state);
    if (!pv || pv.exp < Date.now()) return void res.status(400).type("html").send(page("Sign-in expired", `<h1>That sign-in took too long</h1><p>Ask the assistant again for a new link.</p>`));
    const app = this.apps[pv.app];
    if (q.searchParams.get("error"))
      return void res.status(400).type("html").send(page("Not connected", `<h1>${esc(title(app))} wasn't connected</h1><p>${esc(q.searchParams.get("error_description") ?? q.searchParams.get("error") ?? "")}</p>`));
    const cfg = await this.config(app);
    const t = await oc.authorizationCodeGrant(cfg, q, { pkceCodeVerifier: pv.verifier, expectedState: state, expectedNonce: pv.nonce, idTokenExpected: !!pv.nonce },
      undefined, pv.dpop ? { DPoP: oc.getDPoPHandle(cfg, pv.dpop) } : undefined);
    // The account that signed in must be this person: otherwise someone could connect their own
    // account under another person's identity (or be tricked into the reverse).
    const email = String(t.claims()?.email ?? "").toLowerCase();
    if (app.oauth!.matchIdentity && email !== pv.user) {
      log("oauth-identity-mismatch", { user: pv.user, app: app.name, signedInAs: email || "(no email claim)" });
      return void res.status(403).type("html").send(page("Wrong account", `<h1>That's a different account</h1><p>You're using the assistant as <b>${esc(pv.user)}</b>, but signed in to ${esc(title(app))} as <b>${esc(email || "an account with no email")}</b>. Nothing was connected. Try again with your own account.</p>`));
    }
    const dpop = pv.dpop ? { pub: await subtle.exportKey("jwk", pv.dpop.publicKey), priv: await subtle.exportKey("jwk", pv.dpop.privateKey) } : undefined;
    const g = this.store(pv.user, app, t, dpop, String(t.claims()?.acr ?? "") || undefined);
    log("oauth-connected", { user: pv.user, app: app.name, type: g.type, refresh: !!g.refresh, acr: g.acr });
    this.onConnected(pv.user, app.name);
    res.type("html").send(page("Connected", `<h1>${esc(title(app))} is connected</h1><p class="who">${esc(pv.user)}</p><p>You can close this window and go back to LibreChat.</p>`, 2500));
  }

  private sweep() { const n = Date.now(); for (const [k, v] of this.pending) if (v.exp < n) this.pending.delete(k); }
}

// ---- helpers -------------------------------------------------------------------------------------
const title = (a: AppConfig) => a.title ?? a.name;
const log = (event: string, extra: Record<string, unknown>) => console.log(JSON.stringify({ at: new Date().toISOString(), event, ...extra }));

function params(o: OAuthConfig, authz: boolean): Record<string, string> {
  const p: Record<string, string> = { ...(o.extraParams ?? {}) };
  if (o.resource) p.resource = o.resource;
  if (o.audience) p.audience = o.audience;
  return authz ? p : (o.resource ? { resource: o.resource } : {});
}

function clientAuth(name: string, o: OAuthConfig): oc.ClientAuth {
  const secret = () => {
    const s = o.clientSecretEnv ? process.env[o.clientSecretEnv] : undefined;
    if (!s) throw new BrokerError("config", `${name}: client secret env var ${o.clientSecretEnv ?? "(clientSecretEnv)"} is not set.`, name);
    return s;
  };
  switch (o.clientAuth) {
    case "none": return oc.None();
    case "client_secret_post": return oc.ClientSecretPost(secret());
    case "tls_client_auth": return oc.TlsClientAuth();
    case "private_key_jwt": {
      if (!o.privateKeyFile) throw new BrokerError("config", `${name}: private_key_jwt needs privateKeyFile.`, name);
      const pem = readFileSync(o.privateKeyFile, "utf8");
      // KeyObject -> CryptoKey (openid-client signs with WebCrypto).
      const ko = createPrivateKey(pem);
      const alg = ko.asymmetricKeyType === "ec" ? { name: "ECDSA", namedCurve: (ko.asymmetricKeyDetails?.namedCurve === "prime256v1" ? "P-256" : ko.asymmetricKeyDetails?.namedCurve === "secp384r1" ? "P-384" : "P-521") }
        : ko.asymmetricKeyType === "ed25519" ? { name: "Ed25519" } : { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
      const key = (ko as unknown as { toCryptoKey(a: unknown, e: boolean, u: string[]): CryptoKey }).toCryptoKey(alg, false, ["sign"]);
      return oc.PrivateKeyJwt(o.privateKeyKid ? { key, kid: o.privateKeyKid } : key);
    }
    default: return oc.ClientSecretBasic(secret());
  }
}

function manual(app: AppConfig, o: OAuthConfig, metadata: Partial<oc.ClientMetadata>, auth: oc.ClientAuth): oc.Configuration {
  const issuer = o.issuer ?? new URL(o.authorizationEndpoint!).origin;
  return new oc.Configuration({ issuer, authorization_endpoint: o.authorizationEndpoint, token_endpoint: o.tokenEndpoint, revocation_endpoint: o.revocationEndpoint },
    o.clientId, metadata, auth);
}

async function importPair(j: { pub: JsonWebKey; priv: JsonWebKey }): Promise<CryptoKeyPair> {
  const alg = { name: "ECDSA", namedCurve: "P-256" };
  return {
    publicKey: await subtle.importKey("jwk", j.pub, alg, true, ["verify"]),
    privateKey: await subtle.importKey("jwk", j.priv, alg, false, ["sign"]),
  };
}

function jwtClaim(token: string, claim: string): string | undefined {
  const p = token.split(".");
  if (p.length !== 3) return undefined;
  try { const v = JSON.parse(Buffer.from(p[1], "base64url").toString())[claim]; return v === undefined ? undefined : String(v); } catch { return undefined; }
}

const errText = (e: unknown) => {
  const x = e as { error?: string; error_description?: string; message?: string; code?: string };
  return x?.error ? `${x.error}${x.error_description ? `: ${x.error_description}` : ""}` : x?.message ?? String(e);
};
const isGrantGone = (e: unknown) => ["invalid_grant", "invalid_token", "unauthorized_client"].includes((e as { error?: string })?.error ?? "");

function fail(res: ExResponse, e: unknown) {
  log("oauth-error", { error: errText(e) });
  if (!res.headersSent) res.status(502).type("html").send(page("Sign-in problem", `<h1>Sign-in didn't complete</h1><p class="err">${esc(errText(e))}</p><p>Ask the assistant again for a new link.</p>`));
}

/** Read a "Bearer/DPoP error=..., acr_values=..." challenge. */
export function challenge(www: string | undefined): { error?: string; acr?: string; maxAge?: string } {
  if (!www) return {};
  const get = (k: string) => new RegExp(`${k}="?([^",]+)"?`, "i").exec(www)?.[1];
  return { error: get("error"), acr: get("acr_values"), maxAge: get("max_age") };
}
