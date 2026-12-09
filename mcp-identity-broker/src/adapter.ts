import type { AppConfig, EndpointConfig } from "./config.js";
import { BrokerError, httpError } from "./errors.js";
import { classifyPage, decode, type Doc, ssoGateway } from "./formats.js";
import { CookieJar } from "./httpx.js";
import { get, type Hit, type Item, mapHits, mapItem } from "./map.js";
import { challenge, type OAuthManager } from "./oauth.js";
import type { PasswordManager } from "./password.js";
import type { RelayHub } from "./relay/hub.js";
import { runSteps } from "./steps.js";
import { cqlEscape, fillBody, fillRaw, fillUrl, type Vars, withParam } from "./templates.js";
import { direct, type InResponse, networkError, type OutRequest, readResponse, send } from "./transport.js";

/**
 * One generic adapter for every app. Everything app-specific comes from apps.yaml; this file
 * only knows how to build a request, survive the usual failures, and turn the answer into hits.
 */
export interface CallContext {
  user: string;                                   // verified identity key
  headers: Record<string, string | undefined>;    // the MCP request's headers (user tokens live here)
  agent?: string;                                 // which AI agent is acting (agents config), if any
}

export interface Result<T> { value: T; notes: string[] }

const AUDIT_HEADER = "X-Acting-Via";
const MAX_RETRY_WAIT_S = 5;

type Session = { vars: Vars; jar: CookieJar; exp: number };

export class Adapter {
  private readonly sessions = new Map<string, Session>();
  private readonly building = new Map<string, Promise<Session>>();

  constructor(private readonly hub: RelayHub, private readonly oauth?: OAuthManager, private readonly passwords?: PasswordManager) {}

  /** Forget a person's sign-in session for an app (consent withdrawn, credentials changed). */
  dropSession(user: string, app: string) { this.sessions.delete(`${user}\0${app}`); }

  async search(ctx: CallContext, app: AppConfig, query: string): Promise<Result<Hit[]>> {
    const ep = app.search;
    if (!ep) return { value: [], notes: [] };
    const vars = this.vars(app, ep, { query });
    const hits: Hit[] = [];
    const notes: string[] = [];
    const seen = new Set<string>();
    const paging = ep.paging;
    const pages = paging ? paging.maxPages : 1;
    let path = fillUrl(ep.path, vars);
    for (let i = 0; i < pages && hits.length < app.maxHits; i++) {
      if (paging?.param) path = withParam(fillUrl(ep.path, vars), paging.param, paging.start + i * paging.step);
      const { doc, res } = await this.call(ctx, app, ep, path, vars);
      notes.push(...res.notes);
      const page = mapHits(doc, ep.response, app.baseUrl);
      let fresh = 0;
      for (const h of page) if (!seen.has(h.id)) { seen.add(h.id); hits.push(h); fresh++; }
      if (!fresh || !paging) break;
      if (paging.next) {
        const next = nextLink(doc, res, paging.next);
        if (!next) break;
        path = next;
      }
    }
    if (pages > 1 && hits.length >= app.maxHits) notes.push(`${app.title ?? app.name}: showing the first ${app.maxHits} results.`);
    return { value: hits.slice(0, app.maxHits), notes: dedupe(notes) };
  }

  async fetch(ctx: CallContext, app: AppConfig, id: string): Promise<Result<Item>> {
    const ep = app.fetch;
    // Search results from HTML apps carry the item's own link as their id (absolute, or relative to
    // the app's host). Fetch those as-is; sameOrigin() still refuses anything off the app's origin.
    const path = /^https?:\/\//i.test(id) ? id
      : /^\/(?!\/)/.test(id) ? new URL(id, new URL(app.baseUrl).origin).toString()
      : fillUrl(ep.path, this.vars(app, ep, { id }));
    const { doc, res } = await this.call(ctx, app, ep, path, this.vars(app, ep, { id }));
    const item = mapItem(doc, ep.response, app.baseUrl);
    if (!item.url) item.url = res.finalUrl;
    return { value: item, notes: res.notes };
  }

  private vars(app: AppConfig, ep: EndpointConfig, v: { query?: string; id?: string }) {
    const out: Record<string, string | number | undefined> = { ...v, limit: ep.limit ?? app.maxHits };
    if (ep.cqlTemplate && v.query !== undefined) out.cql = fillRaw(ep.cqlTemplate, { query: v.query }, cqlEscape);
    return out;
  }

  /**
   * Build, send and decode one request: sign-in session first (login form, API-key handshake),
   * then per-request steps (digest, viewstate, XSRF), one polite retry on 429/503, and one
   * session renewal if the app says the session is gone.
   */
  private async call(ctx: CallContext, app: AppConfig, ep: EndpointConfig, path: string, vars: Record<string, string | number | undefined>): Promise<{ doc: Doc; res: InResponse }> {
    const title = app.title ?? app.name;
    const url = sameOrigin(app, path);
    let session = await this.session(ctx, app, vars);
    for (let attempt = 0; ; attempt++) {
      let v: Vars = { ...vars, ...(session?.vars ?? {}) };
      if (ep.prelude) v = await runSteps(app, ep.prelude, v, (r) => this.raw(ctx, app, r, session?.jar), app.baseUrl);
      const headers: Record<string, string> = { Accept: accept(ep.format) };
      for (const [k, val] of Object.entries(ep.headers ?? {})) headers[k] = fillRaw(val, v);
      if (app.strategy === "user-token") {
        const t = app.token!;
        const raw = ctx.headers[t.from.toLowerCase()]?.trim();
        // LibreChat sends the literal "{{VAR}}" when the person hasn't filled the field in yet.
        if (!raw || /^\{\{.*\}\}$/.test(raw))
          throw new BrokerError("no_token", `${title} needs your personal access token. Add it in LibreChat (MCP settings for this server), then ask again.`, app.name);
        const value = raw.replace(/^(bearer|token|basic)\s+/i, "");
        headers[t.header] = `${t.prefix}${value}`;
      }
      const auditValue = `mcp-identity-broker; user=${ctx.user}${ctx.agent ? `; agent=${ctx.agent}` : ""}`;
      if (app.auditHeader && app.strategy !== "pki-relay") headers[AUDIT_HEADER] = auditValue;
      const req: OutRequest = { url, method: ep.method, headers };
      if (ep.method === "POST") {
        const ct = ep.contentType ?? "application/json";
        headers["Content-Type"] = ct;
        req.body = fillBody(ep.body ?? "", v, ct);
      }
      const audit = app.auditHeader && app.strategy === "pki-relay" ? `${AUDIT_HEADER}: ${auditValue}` : undefined;

      let res = await this.raw(ctx, app, req, session?.jar, audit);
      if (res.status === 429 || res.status === 503) {
        // Browsers hide Retry-After from cross-origin pages unless the app exposes it; then assume 1s.
        const ra = res.headers["retry-after"];
        const wait = ra === undefined ? 1 : Number(ra);
        if (Number.isFinite(wait) && wait >= 0 && wait <= MAX_RETRY_WAIT_S) {
          await new Promise((r) => setTimeout(r, Math.max(wait, 0.2) * 1000));
          res = await this.raw(ctx, app, req, session?.jar, audit);
        }
      }

      // Session gone (expired cookie, used-up token): sign in again once, then retry.
      const doc = res.status < 400 ? await decode(res, ep.format) : undefined;
      const loggedOut = !!app.session && (app.session.renewOn.includes(res.status) || (!!doc && classifyPage(doc, title, app.name, url)?.kind === "login_required"));
      if (loggedOut) {
        this.dropSession(ctx.user, app.name);
        if (attempt === 0) { session = await this.session(ctx, app, vars); continue; }
        if (app.strategy === "password") throw this.passwords!.connectError(ctx.user, app, true);
      }
      return this.finish(ctx, app, ep, url, res, doc);
    }
  }

  /** Turn a final answer into a decoded document, or a classified error a person can act on. */
  private async finish(ctx: CallContext, app: AppConfig, ep: EndpointConfig, url: string, res: InResponse, decoded?: Doc): Promise<{ doc: Doc; res: InResponse }> {
    const title = app.title ?? app.name;
    const textForErrors = res.text ?? "";
    if (res.status >= 400) {
      const e = httpError(app.name, title, res.status, res.headers, textForErrors);
      // Through the page, CORS hides WWW-Authenticate, so a 401 can't be told apart further.
      if (res.via === "page" && res.status === 401 && !res.headers["www-authenticate"] && e.kind === "denied")
        throw new BrokerError("login_required", `${title} says you're not signed in (401). If it's an intranet app that uses Windows login, its address must be in the browser's integrated-authentication allowlist; otherwise open ${app.loginUrl ?? app.baseUrl} in a tab and sign in.`, app.name);
      if (app.strategy === "user-token" && e.kind === "denied" && res.status === 401)
        throw new BrokerError("token_rejected", `${title} rejected your personal access token (401). It may have expired or been revoked; create a new one and update it in LibreChat.`, app.name);
      if (app.strategy === "password" && res.status === 401) throw this.passwords!.connectError(ctx.user, app, true);
      throw e;
    }
    // A redirect to an SSO host, or a 200 login page, means "not signed in", not "no data".
    const gw = ssoGateway("", res.finalUrl);
    if (gw && new URL(res.finalUrl).origin !== new URL(app.baseUrl).origin)
      throw loginError(app, title, gw);
    const doc = decoded ?? await decode(res, ep.format);
    const page = classifyPage(doc, title, app.name, app.loginUrl ?? app.baseUrl);
    if (page) {
      if (page.kind === "login_required" && app.strategy === "user-token")
        throw new BrokerError("token_rejected", `${title} answered with a sign-in page instead of data, so it didn't accept your token for this request.`, app.name);
      if (page.kind === "login_required" && app.strategy === "password") throw this.passwords!.connectError(ctx.user, app, true);
      throw page;
    }
    return { doc, res };
  }

  /** The app's sign-in session for this person (run its session steps once; reuse until ttl). */
  private async session(ctx: CallContext, app: AppConfig, vars: Vars): Promise<Session | undefined> {
    if (!app.session) return undefined;
    const key = `${ctx.user}\0${app.name}`;
    const hit = this.sessions.get(key);
    if (hit && hit.exp > Date.now()) return hit;
    const busy = this.building.get(key);
    if (busy) return busy;
    const p = (async () => {
      const jar = new CookieJar();
      const base: Vars = { ...vars };
      if (app.strategy === "password") Object.assign(base, this.passwords!.creds(ctx.user, app));
      let out: Vars;
      try {
        out = await runSteps(app, app.session!.steps, base, (r) => this.raw(ctx, app, r, jar), app.baseUrl);
      } catch (e) {
        if (app.strategy === "password" && e instanceof BrokerError && (e.kind === "denied" || e.kind === "http")) throw this.passwords!.connectError(ctx.user, app, true);
        throw e;
      }
      // Keep what the steps produced; never keep the person's password in session state.
      const { password: _p, query: _q, id: _i, ...kept } = out;
      const s: Session = { vars: kept, jar, exp: Date.now() + app.session!.ttlSec * 1000 };
      this.sessions.set(key, s);
      return s;
    })().finally(() => this.building.delete(key));
    this.building.set(key, p);
    return p;
  }

  /** One HTTP exchange with the app, signed in the way its strategy says. */
  private async raw(ctx: CallContext, app: AppConfig, req: OutRequest, jar?: CookieJar, audit?: string): Promise<InResponse> {
    switch (app.strategy) {
      case "pki-relay":
        return send(this.hub, ctx.user, app, req, audit);
      case "oauth":
        return this.viaOAuth(ctx, app, req);
      case "password": {
        if (app.password!.scheme === "steps") return direct(app, req, jar);
        let auth = this.passwords!.authorize(ctx.user, app, req.method, req.url);
        for (let i = 0; i < 3; i++) {
          const res = await direct(app, { ...req, headers: { ...req.headers, ...(auth ? { Authorization: auth } : {}) } }, jar);
          if (res.status !== 401 || !this.passwords!.learn(ctx.user, app, res.headers["www-authenticate"], !!auth)) return res;
          auth = this.passwords!.authorize(ctx.user, app, req.method, req.url);
          if (!auth) return res;
        }
        return direct(app, { ...req, headers: { ...req.headers, Authorization: auth! } }, jar);
      }
      default:
        return direct(app, req, jar);
    }
  }

  private async viaOAuth(ctx: CallContext, app: AppConfig, req: OutRequest): Promise<InResponse> {
    const subject = /^Bearer\s+(.+)$/i.exec(ctx.headers["authorization"] ?? "")?.[1];
    const who = { subject, agent: ctx.agent, browserOnline: this.hub.isOnline(ctx.user) };
    let widened = false;
    for (let attempt = 0; attempt < 3; attempt++) {
      const tok = await this.oauth!.token(ctx.user, app, who);
      let r: Response;
      try {
        r = await this.oauth!.fetch(app, tok, req.url, req.method, req.headers, req.body);
      } catch (e) {
        if (e instanceof BrokerError) throw e;
        throw networkError(e, app.title ?? app.name, app.name, app.timeoutMs);
      }
      const res = await readResponse(app, r, req.url);
      if (res.status !== 401 && res.status !== 403) return res;
      const ch = challenge(res.headers["www-authenticate"]);
      if (ch.error === "insufficient_user_authentication" || (ch.error === "insufficient_scope" && ch.acr))
        throw this.oauth!.connectError(ctx.user, app, "step_up", ch.acr ?? app.oauth!.acr ?? "mfa");
      if (ch.error === "insufficient_scope" && ch.scope) {
        // More permission needed (RFC 6750): re-exchange with it once, or ask the person to grant it.
        if (app.oauth!.exchange && !widened && this.oauth!.widen(ctx.user, app, ch.scope)) { widened = true; continue; }
        if (app.oauth!.exchange && !app.oauth!.interactive)
          throw new BrokerError("denied", `${app.title ?? app.name} needs permission (${ch.scope}) that your organisation's sign-in server won't grant ${ctx.agent ? `to this agent (${ctx.agent}) acting for you` : "you"}.`, app.name);
        throw this.oauth!.connectError(ctx.user, app, "scope", undefined, ch.scope);
      }
      if (res.status === 401 && attempt === 0) {
        // Token revoked or expired early: drop the cached one and try once more (refresh/exchange).
        this.oauth!.forget(ctx.user, app.name, "invalid");
        await this.oauth!.expire(ctx.user, app);
        continue;
      }
      return res;
    }
    throw this.oauth!.connectError(ctx.user, app, "expired");
  }
}

function loginError(app: AppConfig, title: string, gw: string) {
  const at = app.loginUrl ?? app.baseUrl;
  return new BrokerError("login_required", `${title} sent you to sign in (${gw}). Open ${at} in a browser tab, sign in, then ask again.`, app.name, { loginUrl: at });
}

/** Only ever talk to the configured app: ids and "next" links can't point the broker elsewhere. */
function sameOrigin(app: AppConfig, path: string): string {
  const base = new URL(app.baseUrl + "/");
  const url = /^https?:\/\//i.test(path) ? new URL(path) : new URL(path.replace(/^\/+/, ""), base);
  if (url.origin !== base.origin)
    throw new BrokerError("config", `Refused to follow a link from ${app.title ?? app.name} to another site (${url.origin}).`, app.name);
  return url.toString();
}

function nextLink(doc: Doc, res: InResponse, spec: string): string | undefined {
  if (spec === "link-header") {
    const m = /<([^>]+)>\s*;\s*rel="?next"?/i.exec(res.headers["link"] ?? "");
    return m?.[1];
  }
  if (doc.kind === "json" || doc.kind === "xml") {
    const v = get(doc.data, spec);
    return typeof v === "string" && v ? v : undefined;
  }
  if (doc.kind === "html") return doc.root.querySelector(spec)?.getAttribute("href") ?? undefined;
  return undefined;
}

function accept(fmt: string): string {
  switch (fmt) {
    case "json": return "application/json";
    case "xml": return "application/xml, text/xml;q=0.9";
    case "html": return "text/html";
    case "pdf": return "application/pdf";
    default: return "application/json, application/xml;q=0.9, text/html;q=0.8, */*;q=0.5";
  }
}

const dedupe = (a: string[]) => [...new Set(a)];
