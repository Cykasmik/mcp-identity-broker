import { Adapter, type CallContext } from "./adapter.js";
import type { AppConfig, BrokerConfig } from "./config.js";
import type { ConsentStore } from "./consent.js";
import { BrokerError, type ErrorKind } from "./errors.js";
import type { Hit, Item } from "./map.js";
import { approvalCode, type OAuthManager } from "./oauth.js";
import type { PasswordManager } from "./password.js";
import { INTERACTIVE_MS, type RelayHub } from "./relay/hub.js";

export interface SourceHit extends Hit { source: string }
export interface SourceProblem { source: string; kind: ErrorKind; message: string; connectUrl?: string; acr?: string }

/**
 * Fans a search out to every connector the person has approved, each with its own deadline,
 * so one slow or broken legacy app never sinks the whole answer.
 */
export class Pipeline {
  private readonly adapter: Adapter;

  constructor(private readonly config: BrokerConfig, private readonly hub: RelayHub, private readonly consent: ConsentStore,
              private readonly oauth?: OAuthManager, private readonly passwords?: PasswordManager) {
    this.adapter = new Adapter(hub, oauth, passwords);
  }

  get apps(): AppConfig[] { return Object.values(this.config.apps); }

  async search(ctx: CallContext, query: string, only?: string[]): Promise<{ hits: SourceHit[]; problems: SourceProblem[]; notes: string[] }> {
    const targets = this.apps.filter((a) => a.search && (!only?.length || only.includes(a.name)));
    const unknown = only?.filter((n) => !this.config.apps[n]) ?? [];
    const problems: SourceProblem[] = unknown.map((n) => ({ source: n, kind: "config", message: `No connector called '${n}'.` }));
    const { allowed: gated, blocked } = this.gate(ctx, targets);
    problems.push(...blocked);
    const { ok: allowed, problems: unapproved } = await this.approve(ctx, gated, `search for "${query.slice(0, 60)}"`);
    problems.push(...unapproved);

    const settled = await Promise.allSettled(allowed.map((a) => deadline(a, this.adapter.search(ctx, a, query))));
    const hits: SourceHit[] = [];
    const notes: string[] = [];
    settled.forEach((r, i) => {
      const a = allowed[i];
      if (r.status === "fulfilled") {
        hits.push(...r.value.value.map((h) => ({ ...h, source: a.name })));
        notes.push(...r.value.notes);
      } else problems.push(problem(a, r.reason));
    });
    this.offerConnect(ctx.user, problems);
    log(ctx.user, "search", { apps: allowed.map((a) => a.name), hits: hits.length, problems: problems.map((p) => `${p.source}:${p.kind}`) });
    return { hits, problems, notes };
  }

  async fetch(ctx: CallContext, source: string, id: string): Promise<Item & { id: string; source: string; notes: string[] }> {
    const app = this.config.apps[source];
    if (!app) throw new BrokerError("config", `No connector called '${source}'. Known: ${Object.keys(this.config.apps).join(", ")}.`);
    const { blocked } = this.gate(ctx, [app]);
    if (blocked.length) throw new BrokerError(blocked[0].kind, blocked[0].message, source);
    const { problems: unapproved } = await this.approve(ctx, [app], `read "${id.slice(0, 60)}"`);
    if (unapproved.length) throw new BrokerError(unapproved[0].kind, unapproved[0].message, source);
    try {
      const r = await deadline(app, this.adapter.fetch(ctx, app, id));
      log(ctx.user, "fetch", { app: source, ok: true });
      return { ...r.value, id, source, notes: r.notes };
    } catch (e) {
      const p = problem(app, e);
      log(ctx.user, "fetch", { app: source, ok: false, kind: p.kind });
      this.offerConnect(ctx.user, [p]);
      throw new BrokerError(p.kind, p.message, source);
    }
  }

  /** Put a Connect button for each app that needs the person in their LibreChat tab (the link is also in the message). */
  private offerConnect(user: string, problems: SourceProblem[]) {
    const apps = problems.filter((p) => p.connectUrl).map((p) => ({
      name: p.source, title: this.config.apps[p.source]?.title ?? p.source, kind: p.kind, url: p.connectUrl, acr: p.acr,
    }));
    if (apps.length) this.hub.notify(user, { type: "connect-request", apps });
  }

  /** Connect links for these apps (used by request_access), without calling them. */
  connectLinks(user: string, names: string[]): { name: string; url: string }[] {
    const out: { name: string; url: string }[] = [];
    for (const n of names) {
      const a = this.config.apps[n];
      if (!a) continue;
      const e = a.strategy === "oauth" && !a.oauth!.exchange && this.oauth!.status(user, a) === "not connected" ? this.oauth!.connectError(user, a, "not_connected")
        : a.strategy === "password" && this.passwords!.status(user, a) === "not saved" ? this.passwords!.connectError(user, a, false) : undefined;
      if (e?.detail?.connectUrl) out.push({ name: n, url: String(e.detail.connectUrl) });
    }
    if (out.length) this.hub.notify(user, { type: "connect-request", apps: out.map((o) => ({ name: o.name, title: this.config.apps[o.name].title ?? o.name, kind: "connect_required", url: o.url })) });
    return out;
  }

  /** Forget everything held for a person/app: used when they withdraw consent. */
  async disconnect(user: string, name: string) {
    const a = this.config.apps[name];
    if (!a) return;
    this.adapter.dropSession(user, name);
    if (a.strategy === "oauth") await this.oauth?.disconnect(user, a);
    if (a.strategy === "password") this.passwords?.forget(user, name);
  }

  connection(user: string, a: AppConfig): string {
    switch (a.strategy) {
      case "oauth": return this.oauth?.status(user, a) ?? "unknown";
      case "password": return `password ${this.passwords?.status(user, a) ?? "unknown"}`;
      case "pki-relay": return a.appToken ? "the app's own sign-in, in your browser" : "your browser";
      default: return "your personal access token";
    }
  }

  /** What the person has connected, for the connectors tool. */
  connectors(user: string, agent?: string) {
    return {
      browserConnected: this.hub.isOnline(user),
      extension: this.hub.hasExtension(user),
      apps: this.apps.map((a) => ({
        name: a.name, title: a.title ?? a.name, url: a.baseUrl,
        signIn: signIn(a), connection: this.connection(user, a),
        consent: this.config.consent.required ? this.consent.check(user, a.name) : "not required",
        canSearch: !!a.search,
        approval: a.approval?.per === "request" ? `each request (${a.approval.via})` : "once per connector",
        agentAllowed: this.agentAllows(agent, a),
      })),
    };
  }

  /** Ask the person's browser to show the consent dialog for these apps (the model can ask, never approve). */
  requestConsent(user: string, names: string[]): { shown: boolean; apps: string[] } {
    const apps = names.map((n) => this.config.apps[n]).filter(Boolean)
      .filter((a) => this.consent.check(user, a.name) !== "allowed");
    if (!apps.length) return { shown: false, apps: [] };
    const shown = this.hub.requestConsent(user, apps.map((a) => ({ name: a.name, title: a.title ?? a.name, baseUrl: a.baseUrl, access: access(a) })));
    return { shown, apps: apps.map((a) => a.name) };
  }

  /** May this agent use this app at all? (The person's own rights are the app's business.) */
  agentAllows(agent: string | undefined, app: AppConfig): boolean {
    const ag = this.config.agents;
    if (!ag) return true;
    const list = ag.list[agent ?? ag.default]?.apps ?? [];
    return list.includes("*") || list.includes(app.name);
  }

  private gate(ctx: { user: string; agent?: string }, apps: AppConfig[]) {
    const user = ctx.user;
    const blocked: SourceProblem[] = [];
    // The agent's own allowlist first: a call goes ahead only if the person AND the agent may use the app.
    const agentOk = apps.filter((a) => {
      if (this.agentAllows(ctx.agent, a)) return true;
      const t = this.config.agents!.list[ctx.agent ?? this.config.agents!.default]?.title ?? ctx.agent;
      blocked.push({ source: a.name, kind: "denied", message: `This assistant (${t}) isn't allowed to use ${a.title ?? a.name}, even though you are. An administrator decides which agents can use which systems.` });
      return false;
    });
    if (!this.config.consent.required) return { allowed: agentOk, blocked };
    const allowed: AppConfig[] = [];
    const ask: AppConfig[] = [];
    for (const a of agentOk) {
      const s = this.consent.check(user, a.name);
      if (s === "allowed") allowed.push(a);
      else if (s === "denied") blocked.push({ source: a.name, kind: "consent_required", message: `You declined access to ${a.title ?? a.name}. You can change that from the connectors panel in LibreChat.` });
      else ask.push(a);
    }
    if (ask.length) {
      const shown = this.hub.requestConsent(user, ask.map((a) => ({ name: a.name, title: a.title ?? a.name, baseUrl: a.baseUrl, access: access(a) })));
      for (const a of ask)
        blocked.push({
          source: a.name, kind: "consent_required",
          message: shown
            ? `${a.title ?? a.name} isn't approved yet. An approval prompt is open in your LibreChat tab; approve it, then ask again.`
            : `${a.title ?? a.name} isn't approved yet. Open or refresh LibreChat to see the approval prompt, then ask again.`,
        });
    }
    return { allowed, blocked };
  }

  /**
   * Per-request approval: apps set to `approval: { per: request }` need the person to say yes to
   * THIS call, in their LibreChat tab or (CIBA) on their phone. Both show the same short code.
   * Nothing the model sends can approve; only the person's own browser or phone.
   */
  private async approve(ctx: CallContext, apps: AppConfig[], action: string): Promise<{ ok: AppConfig[]; problems: SourceProblem[] }> {
    const need = apps.filter((a) => a.approval?.per === "request");
    if (!need.length) return { ok: apps, problems: [] };
    const ok = apps.filter((a) => !need.includes(a));
    const problems: SourceProblem[] = [];
    const online = this.hub.isOnline(ctx.user);
    const browser = need.filter((a) => a.approval!.via === "browser" || (a.approval!.via === "browser-then-ciba" && online));
    const phone = need.filter((a) => !browser.includes(a));
    const code = approvalCode();
    const agentTitle = this.config.agents ? this.config.agents.list[ctx.agent ?? this.config.agents.default]?.title ?? ctx.agent ?? this.config.agents.default : undefined;
    const names = (xs: AppConfig[]) => xs.map((a) => a.title ?? a.name).join(", ");
    const waitSec = Math.max(...need.map((a) => a.approval!.timeoutSec));

    const viaBrowser = (async () => {
      if (!browser.length) return;
      if (!online) {
        for (const a of browser) problems.push({ source: a.name, kind: "consent_required", message: `${a.title ?? a.name} needs you to approve each request in LibreChat, and your LibreChat tab isn't connected. Open it, then ask again.` });
        return;
      }
      const d = await this.hub.askApproval(ctx.user, {
        code, action, agent: agentTitle, apps: browser.map((a) => ({ name: a.name, title: a.title ?? a.name })),
      }, waitSec * 1000);
      log(ctx.user, "approval", { via: "browser", code, decisions: d });
      for (const a of browser) {
        if (d[a.name] === true) ok.push(a);
        else problems.push({ source: a.name, kind: d[a.name] === false ? "denied" : "consent_required",
          message: d[a.name] === false ? `You declined this request to ${a.title ?? a.name}.` : `This request to ${a.title ?? a.name} wasn't approved in time (approval code ${code}). Ask again when you're ready to approve it.` });
      }
    })();

    const viaPhone = (async () => {
      if (!phone.length) return;
      const ap = this.config.approver && this.config.apps[this.config.approver.app];
      if (!ap || !this.oauth) {
        for (const a of phone) problems.push({ source: a.name, kind: "config", message: `${a.title ?? a.name} needs approval on your phone, but no approver (CIBA) is configured.` });
        return;
      }
      this.hub.notify(ctx.user, { type: "approve-phone", code, action, apps: phone.map((a) => a.title ?? a.name) });
      const binding = `${code}: ${agentTitle ? `${agentTitle} wants to ` : ""}${action} in ${names(phone)}`.slice(0, 120);
      try {
        await this.oauth.ciba(ctx.user, ap, { scope: "openid email", binding, waitSec, loginHint: this.config.approver!.loginHint === "sub" ? undefined : ctx.user });
        ok.push(...phone);
        log(ctx.user, "approved", { via: "ciba", apps: phone.map((a) => a.name), code });
      } catch (e) {
        const declined = e instanceof BrokerError && !!e.detail?.declined;
        for (const a of phone) problems.push({ source: a.name, kind: declined ? "denied" : "consent_required",
          message: declined ? `You declined this request to ${a.title ?? a.name} on your phone.` : `${a.title ?? a.name}: ${(e as Error).message}` });
      }
    })();

    await Promise.all([viaBrowser, viaPhone]);
    return { ok, problems };
  }
}

const signIn = (a: AppConfig) => ({
  "pki-relay": "your browser (certificate / SSO / Windows login)",
  oauth: a.oauth?.exchange ? "your LibreChat sign-in, exchanged for an app token" : "a one-time sign-in to the app (OAuth)",
  password: "your own username and password for the app, saved encrypted",
  "user-token": "your personal access token",
} as Record<string, string>)[a.strategy] ?? a.strategy;

const access = (a: AppConfig) => `Read-only ${a.search ? "search and " : ""}read, as you, with ${signIn(a)}.`;

function deadline<T>(app: AppConfig, p: Promise<T>): Promise<T> {
  // Room for one rate-limit retry plus the browser round trip; never unbounded.
  // Apps whose sign-in may need the person (shown a tab by the extension) get that time too.
  const ms = app.timeoutMs * 2 + 7000 + (app.strategy === "pki-relay" && (app.interactive || app.appToken) ? INTERACTIVE_MS : 0);
  let t: NodeJS.Timeout;
  return Promise.race([
    p.finally(() => clearTimeout(t)),
    new Promise<T>((_, rej) => { t = setTimeout(() => rej(new BrokerError("timeout", `${app.title ?? app.name} took too long and was skipped.`, app.name)), ms); }),
  ]);
}

function problem(app: AppConfig, e: unknown): SourceProblem {
  if (e instanceof BrokerError) return {
    source: app.name, kind: e.kind, message: e.message,
    ...(e.detail?.connectUrl ? { connectUrl: String(e.detail.connectUrl) } : {}), ...(e.detail?.acr ? { acr: String(e.detail.acr) } : {}),
  };
  console.error(JSON.stringify({ at: new Date().toISOString(), event: "adapter-crash", app: app.name, error: String((e as Error)?.stack ?? e) }));
  return { source: app.name, kind: "http", message: `${app.title ?? app.name} failed unexpectedly (${(e as Error)?.message ?? e}).` };
}

function log(user: string, op: string, extra: Record<string, unknown>) {
  console.log(JSON.stringify({ at: new Date().toISOString(), event: op, user, ...extra }));
}
