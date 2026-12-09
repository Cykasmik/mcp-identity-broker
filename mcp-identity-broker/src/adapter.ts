import type { AppConfig, EndpointConfig } from "./config.js";
import { BrokerError, httpError } from "./errors.js";
import { classifyPage, decode, type Doc, ssoGateway } from "./formats.js";
import { get, type Hit, type Item, mapHits, mapItem } from "./map.js";
import type { RelayHub } from "./relay/hub.js";
import { cqlEscape, fillBody, fillRaw, fillUrl, withParam } from "./templates.js";
import { type InResponse, type OutRequest, send } from "./transport.js";

/**
 * One generic adapter for every app. Everything app-specific comes from apps.yaml; this file
 * only knows how to build a request, survive the usual failures, and turn the answer into hits.
 */
export interface CallContext {
  user: string;                                   // verified identity key
  headers: Record<string, string | undefined>;    // the MCP request's headers (user tokens live here)
}

export interface Result<T> { value: T; notes: string[] }

const AUDIT_HEADER = "X-Acting-Via";
const MAX_RETRY_WAIT_S = 5;

export class Adapter {
  constructor(private readonly hub: RelayHub) {}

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

  /** Build, send (with one polite retry on 429/503), and decode one request. */
  private async call(ctx: CallContext, app: AppConfig, ep: EndpointConfig, path: string, vars: Record<string, string | number | undefined>): Promise<{ doc: Doc; res: InResponse }> {
    const title = app.title ?? app.name;
    const url = sameOrigin(app, path);
    const headers: Record<string, string> = { Accept: accept(ep.format), ...(ep.headers ?? {}) };
    if (app.strategy === "user-token") {
      const t = app.token!;
      const raw = ctx.headers[t.from.toLowerCase()]?.trim();
      // LibreChat sends the literal "{{VAR}}" when the person hasn't filled the field in yet.
      if (!raw || /^\{\{.*\}\}$/.test(raw))
        throw new BrokerError("no_token", `${title} needs your personal access token. Add it in LibreChat (MCP settings for this server), then ask again.`, app.name);
      const value = raw.replace(/^(bearer|token|basic)\s+/i, "");
      headers[t.header] = `${t.prefix}${value}`;
    }
    const auditValue = `mcp-identity-broker; user=${ctx.user}`;
    if (app.auditHeader && app.strategy !== "pki-relay") headers[AUDIT_HEADER] = auditValue;
    const req: OutRequest = { url, method: ep.method, headers };
    if (ep.method === "POST") {
      const ct = ep.contentType ?? "application/json";
      headers["Content-Type"] = ct;
      req.body = fillBody(ep.body ?? "", vars, ct);
    }
    const audit = app.auditHeader && app.strategy === "pki-relay" ? `${AUDIT_HEADER}: ${auditValue}` : undefined;

    let res = await send(this.hub, ctx.user, app, req, audit);
    if (res.status === 429 || res.status === 503) {
      // Browsers hide Retry-After from cross-origin pages unless the app exposes it; then assume 1s.
      const ra = res.headers["retry-after"];
      const wait = ra === undefined ? 1 : Number(ra);
      if (Number.isFinite(wait) && wait >= 0 && wait <= MAX_RETRY_WAIT_S) {
        await new Promise((r) => setTimeout(r, Math.max(wait, 0.2) * 1000));
        res = await send(this.hub, ctx.user, app, req, audit);
      }
    }

    const textForErrors = res.text ?? "";
    if (res.status >= 400) {
      const e = httpError(app.name, title, res.status, res.headers, textForErrors);
      // Through the page, CORS hides WWW-Authenticate, so a 401 can't be told apart further.
      if (res.via === "page" && res.status === 401 && !res.headers["www-authenticate"] && e.kind === "denied")
        throw new BrokerError("login_required", `${title} says you're not signed in (401). If it's an intranet app that uses Windows login, its address must be in the browser's integrated-authentication allowlist; otherwise open ${app.loginUrl ?? app.baseUrl} in a tab and sign in.`, app.name);
      if (app.strategy === "user-token" && e.kind === "denied" && res.status === 401)
        throw new BrokerError("token_rejected", `${title} rejected your personal access token (401). It may have expired or been revoked; create a new one and update it in LibreChat.`, app.name);
      throw e;
    }
    // A redirect to an SSO host, or a 200 login page, means "not signed in", not "no data".
    const gw = ssoGateway("", res.finalUrl);
    if (gw && new URL(res.finalUrl).origin !== new URL(app.baseUrl).origin)
      throw loginError(app, title, gw);
    const doc = await decode(res, ep.format);
    const page = classifyPage(doc, title, app.name, app.loginUrl ?? app.baseUrl);
    if (page) {
      if (page.kind === "login_required" && app.strategy === "user-token")
        throw new BrokerError("token_rejected", `${title} answered with a sign-in page instead of data, so it didn't accept your token for this request.`, app.name);
      throw page;
    }
    return { doc, res };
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
