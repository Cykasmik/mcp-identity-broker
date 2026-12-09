import { randomInt, randomUUID, webcrypto } from "node:crypto";
import express, { type Express, type Request, type Response as ExResponse } from "express";
import * as oc from "openid-client";
import type { AppConfig, OAuthConfig } from "./config.js";
import { esc, page, type Tickets } from "./connect.js";
import { BrokerError } from "./errors.js";
import { fetchFor } from "./httpx.js";
import { signer, signJwt } from "./keys.js";
import { get } from "./map.js";
import type { Vault } from "./vault.js";
import { log } from "./log.js";

/**
 * OAuth 2.x / OIDC for apps behind an authorization server, acting as the person:
 *
 *   1. token exchange (RFC 8693, or Entra-style on-behalf-of) from the person's LibreChat sign-in:
 *      no prompt at all, when the AS trusts the corporate IdP; optionally with an actor token
 *      naming the AI agent, so the app sees "alice via agent X" (act claim);
 *   2. the person's own stored grant (refresh token, rotated on use);
 *   3. connecting once: authorization code + PKCE in their browser (PAR, DPoP, JWT/mTLS client
 *      auth when offered), the device code flow when the broker's redirect URI can't be
 *      registered, the legacy password grant (password used once, never kept), or CIBA: the
 *      sign-in is pushed to their phone.
 *
 * Step-up (RFC 9470) and more scope (RFC 6750 insufficient_scope) both come back as a link (or a
 * re-exchange) asking for exactly what the API said it needs.
 */
type StoredGrant = {
  access: string; refresh?: string; exp: number; iat?: number; type: "dpop" | "bearer";
  dpop?: { pub: JsonWebKey; priv: JsonWebKey }; acr?: string; scope?: string; at: string;
};
type Pending = { user: string; app: string; verifier?: string; nonce?: string; dpop?: CryptoKeyPair; acr?: string; scope: string; exp: number };
type Cached = { access: string; exp: number; iat?: number; type: "dpop" | "bearer"; dpop?: CryptoKeyPair };
type DeviceState = { user: string; app: string; state: "pending" | "connected" | "failed"; message: string; code: string; uri: string; exp: number };
export interface CallerInfo { subject?: string; agent?: string; browserOnline?: boolean }

/** Renew a little before expiry: 30 s, or a quarter of the token's life if it's short-lived. */
const fresh = (t: { exp: number; iat?: number }) => t.exp - Math.min(30, Math.max(1, Math.floor((t.exp - (t.iat ?? t.exp - 120)) / 4))) > now();

const subtle = webcrypto.subtle as unknown as SubtleCrypto;
const slot = (app: string) => `oauth:${app}`;
const now = () => Math.floor(Date.now() / 1000);

export interface AgentIdentity { id: string; issuer: string; signingKey?: string }

export class OAuthManager {
  private readonly configs = new Map<string, Promise<oc.Configuration>>();
  private readonly pending = new Map<string, Pending>();
  private readonly exchanged = new Map<string, Cached>();
  private readonly refreshing = new Map<string, Promise<StoredGrant>>();
  private readonly cibaBusy = new Map<string, Promise<StoredGrant>>();
  private readonly devices = new Map<string, DeviceState>();
  private readonly extraScope = new Map<string, string>(); // person/app -> scopes the API asked for (exchange apps)

  constructor(private readonly apps: Record<string, AppConfig>, private readonly vault: Vault, private readonly tickets: Tickets,
              private readonly onConnected: (user: string, app: string) => void,
              private readonly agentOf: (name: string | undefined) => AgentIdentity | undefined = () => undefined) {}

  private get redirectUri() { return `${this.tickets.publicUrl}/oauth/callback`; }

  /**
   * Shutdown: wait (up to `ms`) for refreshes already sent to finish and be sealed in the vault.
   * A rotating refresh token used but not yet stored would otherwise be lost, ending the person's
   * connection. Returns how many were still running when time ran out.
   */
  async drain(ms: number): Promise<number> {
    const running = [...this.refreshing.values(), ...this.cibaBusy.values()];
    if (!running.length) return 0;
    let left = running.length;
    await Promise.race([
      Promise.allSettled(running.map((p) => p.finally(() => left--))),
      new Promise((r) => setTimeout(r, ms).unref()),
    ]);
    return left;
  }

  // ---- client configuration ----------------------------------------------------------------
  config(app: AppConfig): Promise<oc.Configuration> {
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
    const f = (o.lenient ? lenientFetch(app, fetchFor(app)) : fetchFor(app)) as unknown as oc.CustomFetch;
    let cfg: oc.Configuration;
    if (o.issuer) {
      try {
        cfg = await oc.discovery(new URL(o.issuer), o.clientId, metadata, auth, { [oc.customFetch]: f, timeout: 10 });
      } catch (e) {
        if (!(o.authorizationEndpoint || o.tokenEndpoint)) throw new BrokerError("unreachable", `${title(app)}: couldn't read the sign-in server's discovery document (${(e as Error).message}).`, app.name);
        cfg = manual(o, metadata, auth); // discovery broken or blocked: use the configured endpoints
      }
    } else cfg = manual(o, metadata, auth);
    cfg[oc.customFetch] = f;
    if (o.issuer?.startsWith("http:") || o.tokenEndpoint?.startsWith("http:")) oc.allowInsecureRequests(cfg); // only if the config says so
    return cfg;
  }

  private async usesDpop(app: AppConfig): Promise<boolean> {
    const o = app.oauth!;
    if (o.dpop === "never") return false;
    if (o.dpop === "always") return true;
    // Certificate-bound already (RFC 8705): servers refuse two proof-of-possession methods at once.
    if (o.clientAuth === "tls_client_auth" || app.tls?.certFile) return false;
    return !!(await this.config(app)).serverMetadata().dpop_signing_alg_values_supported?.length;
  }
  private async dpopFor(app: AppConfig, extractable = false) {
    return (await this.usesDpop(app)) ? await oc.randomDPoPKeyPair("ES256", { extractable }) : undefined;
  }

  // ---- getting a token for a call --------------------------------------------------------------
  /** A usable token for this person and app, or a classified error saying what they must do. */
  async token(user: string, app: AppConfig, who: CallerInfo): Promise<Cached> {
    const o = app.oauth!;
    if (o.exchange) {
      try {
        return await this.exchange(user, app, who);
      } catch (e) {
        if (!o.exchange.fallback || !o.interactive) throw e;
        log("exchange-fallback", { user, app: app.name, why: (e as Error).message });
      }
    }
    const g = this.vault.get<StoredGrant>(user, slot(app.name));
    if (!g) {
      // No grant: push the sign-in to their phone (CIBA) when configured, else a connect link.
      if (o.ciba === "prefer" || (o.ciba === "fallback" && who.browserOnline === false)) return await this.live(await this.cibaConnect(user, app));
      throw this.connectError(user, app, "not_connected");
    }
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
      dpop, acr: jwtClaim(t.access_token, "acr") ?? acr, scope: t.scope ?? prev?.scope, at: new Date().toISOString(),
    };
    this.vault.set(user, slot(app.name), g);
    return g;
  }

  /** The API wants more scope than the exchange asked for: ask for it next time (once). */
  widen(user: string, app: AppConfig, scope: string): boolean {
    const key = `${user}\0${app.name}`;
    const had = this.extraScope.get(key) ?? "";
    const next = union(had, scope);
    if (next === had) return false;
    this.extraScope.set(key, next);
    for (const k of this.exchanged.keys()) if (k.startsWith(`${key}\0`)) this.exchanged.delete(k);
    return true;
  }

  /** An actor token naming the agent (RFC 8693 actor_token), signed with the broker's agent key. */
  private async actorToken(app: AppConfig, agentName: string | undefined): Promise<string> {
    const ag = this.agentOf(agentName);
    if (!ag?.signingKey) throw new BrokerError("config", `${title(app)}: actor tokens need agents.signingKey in apps.yaml.`, app.name);
    const cfg = await this.config(app);
    const t = now();
    return signJwt(signer(ag.signingKey), { iss: ag.issuer, sub: ag.id, aud: cfg.serverMetadata().issuer, iat: t, exp: t + 60, jti: randomUUID() });
  }

  /** RFC 8693 token exchange or Entra-style OBO, with the person's LibreChat token as the subject. */
  private async exchange(user: string, app: AppConfig, who: CallerInfo): Promise<Cached> {
    const x = app.oauth!.exchange!;
    const key = `${user}\0${app.name}\0${x.actor ? who.agent ?? "" : ""}`;
    const hit = this.exchanged.get(key);
    if (hit && fresh(hit)) return hit;
    const subject = who.subject;
    if (!subject) throw new BrokerError("config", `${title(app)}: no LibreChat sign-in token to exchange.`, app.name);
    const cfg = await this.config(app);
    const pair = await this.dpopFor(app);
    const opts = pair ? { DPoP: oc.getDPoPHandle(cfg, pair) } : undefined;
    const p: Record<string, string> = {};
    const scope = union(x.scope ?? app.oauth!.scope, this.extraScope.get(`${user}\0${app.name}`) ?? "");
    if (scope) p.scope = scope;
    if (x.resource ?? app.oauth!.resource) p.resource = (x.resource ?? app.oauth!.resource)!;
    if (x.audience ?? app.oauth!.audience) p.audience = (x.audience ?? app.oauth!.audience)!;
    if (x.actor) { p.actor_token = await this.actorToken(app, who.agent); p.actor_token_type = "urn:ietf:params:oauth:token-type:jwt"; }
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
    log("exchange", { user, app: app.name, style: x.style, dpop: !!pair, actor: x.actor ? who.agent : undefined, scope: p.scope });
    return c;
  }

  /** Call the app's API with the token (DPoP proofs, nonce retries and mTLS handled here). */
  async fetch(app: AppConfig, tok: Cached, url: string, method: string, headers: Record<string, string>, body?: string): Promise<Response> {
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
    for (const k of this.exchanged.keys()) if (k.startsWith(`${user}\0${app}\0`)) this.exchanged.delete(k);
    if (why === "revoked") { this.vault.delete(user, slot(app)); this.extraScope.delete(`${user}\0${app}`); }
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
    if (app.oauth?.exchange) return `automatic (token exchange from your LibreChat sign-in${app.oauth.exchange.actor ? ", naming the agent" : ""})`;
    const g = this.vault.get<StoredGrant>(user, slot(app.name));
    return g ? `connected${g.acr ? ` (sign-in strength ${g.acr})` : ""}` : "not connected";
  }

  connectError(user: string, app: AppConfig, why: "not_connected" | "expired" | "step_up" | "scope", acr?: string, scope?: string): BrokerError {
    if (!app.oauth!.interactive)
      return new BrokerError("denied", `${title(app)} can only be used through automatic sign-in, and that didn't work.`, app.name);
    const url = this.tickets.issue(user, app, why, acr, scope);
    const msg = why === "step_up"
      ? `${title(app)} needs a stronger sign-in for this (${acr}). Open this link to confirm it's you, then ask again: ${url}`
      : why === "scope"
        ? `${title(app)} needs more permission for this (${scope}). Open this link to grant it, then ask again: ${url}`
        : why === "expired"
          ? `Your connection to ${title(app)} has ended. Open this link to reconnect, then ask again: ${url}`
          : `${title(app)} isn't connected yet. Open this link to sign in to it as you, then ask again: ${url}`;
    return new BrokerError(why === "step_up" ? "step_up_required" : "connect_required", msg, app.name, { connectUrl: url, acr, scope });
  }

  // ---- CIBA: the sign-in (or an approval) is pushed to the person's phone ---------------------------
  /**
   * Run one CIBA request for this person and wait for their answer. login_hint is their email
   * (or LibreChat subject), binding_message is what their phone shows (and so does LibreChat).
   */
  async ciba(user: string, app: AppConfig, opts: { scope: string; binding: string; resource?: string; acr?: string; loginHint?: string; waitSec: number; dpop?: CryptoKeyPair }) {
    const cfg = await this.config(app);
    if (!cfg.serverMetadata().backchannel_authentication_endpoint)
      throw new BrokerError("config", `${title(app)}'s sign-in server doesn't offer CIBA (no backchannel_authentication_endpoint).`, app.name);
    const p: Record<string, string> = { scope: opts.scope, login_hint: opts.loginHint ?? user, binding_message: opts.binding };
    if (opts.resource) p.resource = opts.resource;
    if (opts.acr) p.acr_values = opts.acr;
    let req: oc.BackchannelAuthenticationResponse;
    try { req = await oc.initiateBackchannelAuthentication(cfg, p); }
    catch (e) { throw new BrokerError("denied", `${title(app)} wouldn't send a sign-in request to your phone (${errText(e)}).`, app.name); }
    log("ciba-sent", { user, app: app.name, binding: opts.binding });
    try {
      const t = await oc.pollBackchannelAuthenticationGrant(cfg, req, undefined, {
        signal: AbortSignal.timeout(opts.waitSec * 1000), ...(opts.dpop ? { DPoP: oc.getDPoPHandle(cfg, opts.dpop) } : {}),
      });
      const email = String(t.claims()?.email ?? "").toLowerCase();
      if (email && email !== user) throw new BrokerError("denied", `${title(app)} answered for a different account (${email}).`, app.name);
      log("ciba-approved", { user, app: app.name });
      return t;
    } catch (e) {
      if (e instanceof BrokerError) throw e;
      const err = (e as { error?: string; name?: string }).error ?? (e as Error).name;
      log("ciba-ended", { user, app: app.name, result: err });
      if (err === "access_denied") throw new BrokerError("denied", `You declined the request on your phone.`, app.name, { declined: true });
      if (err === "expired_token" || err === "TimeoutError" || err === "AbortError")
        throw new BrokerError("interaction_required", `The request sent to your phone wasn't answered in time.`, app.name);
      throw new BrokerError("unreachable", `${title(app)}: the phone sign-in didn't complete (${errText(e)}).`, app.name);
    }
  }

  private cibaConnect(user: string, app: AppConfig): Promise<StoredGrant> {
    const key = `${user}\0${app.name}`;
    const busy = this.cibaBusy.get(key);
    if (busy) return busy;
    const p = (async () => {
      const o = app.oauth!;
      const dpop = await this.dpopFor(app, true);
      const t = await this.ciba(user, app, { scope: union("openid", o.scope), binding: `Connect ${shortTitle(app)}`, resource: o.resource, acr: o.acr, waitSec: 60, dpop });
      const pair = dpop ? { pub: await subtle.exportKey("jwk", dpop.publicKey), priv: await subtle.exportKey("jwk", dpop.privateKey) } : undefined;
      const g = this.store(user, app, t, pair, String(t.claims()?.acr ?? "") || undefined);
      log("oauth-connected", { user, app: app.name, flow: "ciba", type: g.type, refresh: !!g.refresh });
      this.onConnected(user, app.name);
      return g;
    })().finally(() => this.cibaBusy.delete(key));
    this.cibaBusy.set(key, p);
    return p;
  }

  // ---- the person's browser: start and finish a sign-in ----------------------------------------
  routes(web: Express): void {
    web.get("/oauth/start/:ticket", (req, res) => void this.start(req, res).catch((e) => fail(res, e)));
    web.post("/oauth/start/:ticket", express.urlencoded({ extended: false, limit: "8kb" }), (req, res) => void this.passwordGrant(req, res).catch((e) => fail(res, e)));
    web.get("/oauth/callback", (req, res) => void this.callback(req, res).catch((e) => fail(res, e)));
    web.get("/oauth/device-status/:id", (req, res) => {
      const d = this.devices.get(String(req.params.id));
      res.set("Cache-Control", "no-store").json(d ? { state: d.state, message: d.message } : { state: "failed", message: "This sign-in has expired." });
    });
  }

  private async start(req: Request, res: ExResponse) {
    const id = String(req.params.ticket);
    const t0 = this.tickets.peek(id);
    const app0 = t0 && this.apps[t0.app];
    if (!t0 || !app0?.oauth) return void res.status(410).type("html").send(page("Link expired", `<h1>This link has expired</h1><p>Ask the assistant again to get a fresh one.</p>`));
    if (app0.oauth.flow === "password") return void res.set("Cache-Control", "no-store").type("html").send(passwordPage(app0, t0.user));
    const t = this.tickets.take(id)!;
    const app = app0;
    const o = app.oauth!;
    const cfg = await this.config(app);
    const meta = cfg.serverMetadata();
    const scope = union(o.scope, t.scope ?? "");
    if (o.flow === "device") return void await this.device(res, t.user, app, cfg, scope);

    const pv: Pending = { user: t.user, app: app.name, acr: t.acr ?? o.acr, scope, exp: Date.now() + 10 * 60_000 };
    const state = oc.randomState();
    const p: Record<string, string> = { redirect_uri: this.redirectUri, scope, state, ...params(o, true) };
    // PKCE: S256 unless the server says it only knows plain (old servers), or it's turned off.
    const methods = meta.code_challenge_methods_supported;
    const pkce = o.pkce === "auto" ? (methods && !methods.includes("S256") && methods.includes("plain") ? "plain" : "S256") : o.pkce;
    if (pkce !== "off") {
      pv.verifier = oc.randomPKCECodeVerifier();
      p.code_challenge = pkce === "plain" ? pv.verifier : await oc.calculatePKCECodeChallenge(pv.verifier);
      p.code_challenge_method = pkce;
    }
    if (/\bopenid\b/.test(scope)) { pv.nonce = oc.randomNonce(); p.nonce = pv.nonce; }
    if (pv.acr) {
      // acr_values is only a hint a server may satisfy from an existing session; an essential acr
      // claim isn't. Servers that read both let acr_values win, so send one or the other.
      if (meta.claims_parameter_supported) p.claims = JSON.stringify({ id_token: { acr: { essential: true, values: pv.acr.split(" ") } } });
      else p.acr_values = pv.acr;
    }
    // OIDC servers drop offline_access (no refresh token) unless the request also says prompt=consent;
    // asking for more scope than before needs the consent screen too.
    const prompts = new Set((o.prompt ?? "").split(" ").filter(Boolean));
    if ((/\bopenid\b/.test(scope) && /\boffline_access\b/.test(scope)) || t.reason === "scope") prompts.add("consent");
    if (prompts.size) p.prompt = [...prompts].join(" ");
    if (t.reason === "step_up") p.max_age = "0";
    pv.dpop = await this.dpopFor(app, true);
    const usePar = o.par === "always" || (o.par === "auto" && !!meta.pushed_authorization_request_endpoint);
    const url = usePar
      ? await oc.buildAuthorizationUrlWithPAR(cfg, p, pv.dpop ? { DPoP: oc.getDPoPHandle(cfg, pv.dpop) } : undefined)
      : oc.buildAuthorizationUrl(cfg, p);
    this.sweep();
    this.pending.set(state, pv);
    log("oauth-start", { user: t.user, app: app.name, par: usePar, dpop: !!pv.dpop, acr: pv.acr, pkce, scope: t.scope ? scope : undefined });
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
    await this.finishConnect(res, pv.user, app, cfg, t, pv.dpop, "code");
  }

  /** Check who signed in (matchIdentity), then keep the grant for this person. */
  private async finishConnect(res: ExResponse | undefined, user: string, app: AppConfig, cfg: oc.Configuration, t: oc.TokenEndpointResponse & oc.TokenEndpointResponseHelpers, dpopPair: CryptoKeyPair | undefined, flow: string): Promise<boolean> {
    // The account that signed in must be this person: otherwise someone could connect their own
    // account under another person's identity (or be tricked into the reverse).
    if (app.oauth!.matchIdentity) {
      const email = await this.identify(app, cfg, t, dpopPair).catch((e) => { log("oauth-identity-unknown", { user, app: app.name, error: errText(e) }); return undefined; });
      if (email !== user) {
        log("oauth-identity-mismatch", { user, app: app.name, signedInAs: email ?? "(unknown)" });
        res?.status(403).type("html").send(page("Wrong account", email
          ? `<h1>That's a different account</h1><p>You're using the assistant as <b>${esc(user)}</b>, but signed in to ${esc(title(app))} as <b>${esc(email)}</b>. Nothing was connected. Try again with your own account.</p>`
          : `<h1>Couldn't confirm the account</h1><p>${esc(title(app))} didn't say which account signed in, so nothing was connected. Its administrator can configure identityFrom / identityUrl for it.</p>`));
        return false;
      }
    }
    const dpop = dpopPair ? { pub: await subtle.exportKey("jwk", dpopPair.publicKey), priv: await subtle.exportKey("jwk", dpopPair.privateKey) } : undefined;
    const g = this.store(user, app, t, dpop, String(t.claims()?.acr ?? "") || undefined);
    log("oauth-connected", { user, app: app.name, flow, type: g.type, refresh: !!g.refresh, acr: g.acr, scope: g.scope });
    this.onConnected(user, app.name);
    res?.type("html").send(page("Connected", `<h1>${esc(title(app))} is connected</h1><p class="who">${esc(user)}</p><p>You can close this window and go back to LibreChat.</p>`, 2500));
    return true;
  }

  /** Who signed in: the ID token, the userinfo endpoint, or the app's own "who am I" API. */
  private async identify(app: AppConfig, cfg: oc.Configuration, t: oc.TokenEndpointResponse & oc.TokenEndpointResponseHelpers, dpop?: CryptoKeyPair): Promise<string | undefined> {
    const o = app.oauth!;
    const from = o.identityFrom === "auto"
      ? (t.claims()?.email ? "id_token" : o.identityUrl ? "url" : cfg.serverMetadata().userinfo_endpoint && t.id_token ? "userinfo" : "none")
      : o.identityFrom;
    const pick = (doc: unknown) => { const v = get(doc, o.identityPath); return typeof v === "string" && v.includes("@") ? v.toLowerCase() : undefined; };
    const opts = dpop && String(t.token_type).toLowerCase() === "dpop" ? { DPoP: oc.getDPoPHandle(cfg, dpop) } : undefined;
    switch (from) {
      case "id_token": return pick(t.claims());
      case "userinfo": return pick(await oc.fetchUserInfo(cfg, t.access_token, t.claims()?.sub ?? oc.skipSubjectCheck, opts));
      case "url": {
        const r = await this.fetch(app, { access: t.access_token, exp: 0, type: opts ? "dpop" : "bearer", dpop }, o.identityUrl!, "GET", { accept: "application/json" });
        if (!r.ok) throw new Error(`identity URL answered ${r.status}`);
        return pick(await r.json());
      }
      default: return undefined;
    }
  }

  // ---- device code flow (RFC 8628): no redirect to the broker needed -------------------------------
  private async device(res: ExResponse, user: string, app: AppConfig, cfg: oc.Configuration, scope: string) {
    if (!cfg.serverMetadata().device_authorization_endpoint)
      throw new Error(`${title(app)}'s sign-in server doesn't offer the device flow`);
    const o = app.oauth!;
    const d = await oc.initiateDeviceAuthorization(cfg, { scope, ...(o.resource ? { resource: o.resource } : {}) });
    const id = randomUUID();
    const st: DeviceState = { user, app: app.name, state: "pending", message: "Waiting for you to finish signing in…", code: d.user_code, uri: d.verification_uri_complete ?? d.verification_uri, exp: Date.now() + d.expires_in * 1000 };
    this.devices.set(id, st);
    log("oauth-device-start", { user, app: app.name });
    const dpop = await this.dpopFor(app, true);
    void (async () => {
      try {
        const t = await oc.pollDeviceAuthorizationGrant(cfg, d, undefined, { signal: AbortSignal.timeout(d.expires_in * 1000), ...(dpop ? { DPoP: oc.getDPoPHandle(cfg, dpop) } : {}) });
        const ok = await this.finishConnect(undefined, user, app, cfg, t, dpop, "device");
        Object.assign(st, ok ? { state: "connected", message: `${title(app)} is connected. You can close this window.` } : { state: "failed", message: "That was a different account, so nothing was connected." });
      } catch (e) {
        Object.assign(st, { state: "failed", message: `Not connected (${errText(e)}).` });
        log("oauth-device-failed", { user, app: app.name, error: errText(e) });
      }
      setTimeout(() => this.devices.delete(id), 10 * 60_000).unref();
    })();
    res.set("Cache-Control", "no-store").type("html").send(page(`Connect ${title(app)}`, `<h1>Connect ${esc(title(app))}</h1>
      <p>For <span class="who">${esc(user)}</span>.</p><p>Open the sign-in page and confirm this code:</p>
      <p style="font:600 26px ui-monospace,monospace;letter-spacing:3px;text-align:center" id="code">${esc(d.user_code)}</p>
      <a id="open" href="${esc(st.uri)}" target="_blank" rel="noopener"><button type="button">Open sign-in page</button></a>
      <p id="state">${esc(st.message)}</p>
      <script>(function poll(){fetch("/oauth/device-status/${id}").then(function(r){return r.json()}).then(function(s){document.getElementById("state").textContent=s.message;if(s.state==="pending")setTimeout(poll,2000);else if(s.state==="connected")setTimeout(function(){window.close()},2500)}).catch(function(){setTimeout(poll,4000)})})()</script>`));
  }

  // ---- legacy password grant: the password is used once and thrown away ----------------------------
  private async passwordGrant(req: Request, res: ExResponse) {
    const t = this.tickets.take(String(req.params.ticket));
    const app = t && this.apps[t.app];
    if (!t || !app?.oauth || app.oauth.flow !== "password") return void res.status(410).type("html").send(page("Link expired", `<h1>This link has expired</h1><p>Ask the assistant again to get a fresh one.</p>`));
    const cfg = await this.config(app);
    const o = app.oauth;
    const dpop = await this.dpopFor(app, true);
    let tok;
    try {
      tok = await oc.genericGrantRequest(cfg, "password", { username: String(req.body.username ?? ""), password: String(req.body.password ?? ""), scope: union(o.scope, t.scope ?? ""), ...params(o, false) },
        dpop ? { DPoP: oc.getDPoPHandle(cfg, dpop) } : undefined);
    } catch (e) {
      log("oauth-password-refused", { user: t.user, app: app.name, error: errText(e) });
      const again = this.tickets.issue(t.user, app, "rejected");
      return void res.status(401).type("html").send(page("Not connected", `<h1>${esc(title(app))} didn't accept that</h1><p class="err">${esc(errText(e))}</p><p><a href="${esc(again)}">Try again</a></p>`));
    }
    if (!tok.refresh_token) log("oauth-password-no-refresh", { user: t.user, app: app.name }); // they'll be asked again when it expires
    await this.finishConnect(res, t.user, app, cfg, tok, dpop, "password");
  }

  private sweep() { const n = Date.now(); for (const [k, v] of this.pending) if (v.exp < n) this.pending.delete(k); }
}

// ---- helpers -------------------------------------------------------------------------------------
const title = (a: AppConfig) => a.title ?? a.name;
const shortTitle = (a: AppConfig) => title(a).replace(/\s*\(.*$/, "").slice(0, 40);
export const union = (a: string, b: string) => [...new Set(`${a} ${b}`.split(/\s+/).filter(Boolean))].join(" ");
export const approvalCode = () => String(randomInt(1000, 10000));

function passwordPage(app: AppConfig, user: string) {
  return page(`Connect ${title(app)}`, `<h1>Connect ${esc(title(app))}</h1>
    <p>For <span class="who">${esc(user)}</span>. If that isn't you, close this page.</p>
    <p>Enter <b>your own</b> sign-in for ${esc(new URL(app.oauth!.tokenEndpoint ?? app.oauth!.issuer ?? app.baseUrl).host)}. It's sent once to that server for a token and <b>not stored</b>.</p>
    <form method="post" autocomplete="off"><label for="username">Username</label><input id="username" name="username" required>
    <label for="password">Password</label><input id="password" name="password" type="password" required><button id="save">Connect</button></form>`);
}

function params(o: OAuthConfig, authz: boolean): Record<string, string> {
  const p: Record<string, string> = { ...(o.extraParams ?? {}) };
  if (o.resource) p.resource = o.resource;
  if (o.audience) p.audience = o.audience;
  return authz ? p : (o.resource ? { resource: o.resource } : {});
}

/** private_key_jwt with any signer (file or KMS): the assertion is built here, signed there. */
function jwtClientAuth(spec: string, kid?: string): oc.ClientAuth {
  const s = signer(spec, kid);
  return (async (as: oc.ServerMetadata, client: oc.ClientMetadata, body: URLSearchParams) => {
    const t = now();
    body.set("client_id", client.client_id);
    body.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    body.set("client_assertion", await signJwt(s, { iss: client.client_id, sub: client.client_id, aud: as.issuer, jti: randomUUID(), iat: t, nbf: t - 5, exp: t + 60 }));
  }) as unknown as oc.ClientAuth;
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
    case "private_key_jwt": return jwtClientAuth(o.signingKey!, o.privateKeyKid);
    default: return oc.ClientSecretBasic(secret());
  }
}

function manual(o: OAuthConfig, metadata: Partial<oc.ClientMetadata>, auth: oc.ClientAuth): oc.Configuration {
  const issuer = o.issuer ?? new URL(o.authorizationEndpoint ?? o.tokenEndpoint!).origin;
  return new oc.Configuration({ issuer, authorization_endpoint: o.authorizationEndpoint, token_endpoint: o.tokenEndpoint, revocation_endpoint: o.revocationEndpoint },
    o.clientId, metadata, auth);
}

/**
 * Token endpoints in the wild: form-encoded answers (old GitHub-style), no token_type, "BearerToken",
 * comma-separated scopes, errors sent with 200. Repair what can be repaired, so a strict client
 * library can still use them; log what was fixed once per app.
 */
export function lenientFetch(app: Pick<AppConfig, "name">, inner: typeof fetch): typeof fetch {
  const told = new Set<string>();
  return (async (input: any, init?: any) => {
    const res = await inner(input, init);
    const body = init?.body;
    const isToken = String(init?.method ?? "GET").toUpperCase() === "POST" && (typeof body === "string" ? body : body instanceof URLSearchParams ? body.toString() : "").includes("grant_type=");
    if (!isToken) return res;
    const text = await res.text();
    const ct = res.headers.get("content-type") ?? "";
    const fixes: string[] = [];
    let j: Record<string, unknown> | undefined;
    try { j = JSON.parse(text); if (!/json/i.test(ct)) fixes.push("content-type"); } catch {
      if (/^[\w.-]+=/.test(text.trim())) { j = Object.fromEntries(new URLSearchParams(text.trim())); fixes.push("form-encoded body"); }
    }
    let status = res.status;
    if (j) {
      if (status === 200 && j.error && !j.access_token) { status = 400; fixes.push("error sent with 200"); }
      if (j.access_token) {
        const tt = String(j.token_type ?? "").toLowerCase();
        if (!tt) { j.token_type = "bearer"; fixes.push("no token_type"); }
        else if (tt !== "bearer" && tt !== "dpop" && tt !== "n_a") { j.token_type = "bearer"; fixes.push(`token_type ${tt}`); }
        if (typeof j.scope === "string" && j.scope.includes(",")) { j.scope = j.scope.split(/\s*,\s*/).join(" "); fixes.push("comma scopes"); }
        if (typeof j.expires_in === "string" && /^\d+$/.test(j.expires_in)) j.expires_in = Number(j.expires_in);
      }
    }
    if (fixes.length && !told.has(fixes.join())) { told.add(fixes.join()); log("oauth-repaired", { app: app.name, fixes }); }
    const headers = new Headers(res.headers);
    headers.delete("content-length"); headers.delete("content-encoding");
    if (j) headers.set("content-type", "application/json");
    return new Response(j ? JSON.stringify(j) : text, { status, statusText: res.statusText, headers });
  }) as unknown as typeof fetch;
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
  try { const v = JSON.parse(Buffer.from(p[1], "base64url").toString())[claim]; return v === undefined ? undefined : typeof v === "object" ? JSON.stringify(v) : String(v); } catch { return undefined; }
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

/** Read a "Bearer/DPoP error=..., acr_values=..., scope=..." challenge. */
export function challenge(www: string | undefined): { error?: string; acr?: string; maxAge?: string; scope?: string } {
  if (!www) return {};
  const get = (k: string) => new RegExp(`(?:^|[\\s,])${k}="([^"]*)"|(?:^|[\\s,])${k}=([^",\\s]+)`, "i").exec(www)?.slice(1).find((x) => x !== undefined);
  return { error: get("error"), acr: get("acr_values"), maxAge: get("max_age"), scope: get("scope") };
}
