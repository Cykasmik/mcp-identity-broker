import { Adapter, type CallContext } from "./adapter.js";
import type { AppConfig, BrokerConfig } from "./config.js";
import type { ConsentStore } from "./consent.js";
import { BrokerError, type ErrorKind } from "./errors.js";
import type { Hit, Item } from "./map.js";
import type { RelayHub } from "./relay/hub.js";

export interface SourceHit extends Hit { source: string }
export interface SourceProblem { source: string; kind: ErrorKind; message: string }

/**
 * Fans a search out to every connector the person has approved, each with its own deadline,
 * so one slow or broken legacy app never sinks the whole answer.
 */
export class Pipeline {
  private readonly adapter: Adapter;

  constructor(private readonly config: BrokerConfig, private readonly hub: RelayHub, private readonly consent: ConsentStore) {
    this.adapter = new Adapter(hub);
  }

  get apps(): AppConfig[] { return Object.values(this.config.apps); }

  async search(ctx: CallContext, query: string, only?: string[]): Promise<{ hits: SourceHit[]; problems: SourceProblem[]; notes: string[] }> {
    const targets = this.apps.filter((a) => a.search && (!only?.length || only.includes(a.name)));
    const unknown = only?.filter((n) => !this.config.apps[n]) ?? [];
    const problems: SourceProblem[] = unknown.map((n) => ({ source: n, kind: "config", message: `No connector called '${n}'.` }));
    const { allowed, blocked } = this.gate(ctx.user, targets);
    problems.push(...blocked);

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
    log(ctx.user, "search", { apps: allowed.map((a) => a.name), hits: hits.length, problems: problems.map((p) => `${p.source}:${p.kind}`) });
    return { hits, problems, notes };
  }

  async fetch(ctx: CallContext, source: string, id: string): Promise<Item & { id: string; source: string; notes: string[] }> {
    const app = this.config.apps[source];
    if (!app) throw new BrokerError("config", `No connector called '${source}'. Known: ${Object.keys(this.config.apps).join(", ")}.`);
    const { blocked } = this.gate(ctx.user, [app]);
    if (blocked.length) throw new BrokerError(blocked[0].kind, blocked[0].message, source);
    try {
      const r = await deadline(app, this.adapter.fetch(ctx, app, id));
      log(ctx.user, "fetch", { app: source, ok: true });
      return { ...r.value, id, source, notes: r.notes };
    } catch (e) {
      const p = problem(app, e);
      log(ctx.user, "fetch", { app: source, ok: false, kind: p.kind });
      throw new BrokerError(p.kind, p.message, source);
    }
  }

  /** What the person has connected, for the connectors tool. */
  connectors(user: string) {
    return {
      browserConnected: this.hub.isOnline(user),
      extension: this.hub.hasExtension(user),
      apps: this.apps.map((a) => ({
        name: a.name, title: a.title ?? a.name, url: a.baseUrl,
        signIn: a.strategy === "pki-relay" ? "your browser (certificate / SSO / Windows login)" : "your personal access token",
        consent: this.config.consent.required ? this.consent.check(user, a.name) : "not required",
        canSearch: !!a.search,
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

  private gate(user: string, apps: AppConfig[]) {
    if (!this.config.consent.required) return { allowed: apps, blocked: [] as SourceProblem[] };
    const allowed: AppConfig[] = [];
    const ask: AppConfig[] = [];
    const blocked: SourceProblem[] = [];
    for (const a of apps) {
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
}

const access = (a: AppConfig) =>
  `Read-only ${a.search ? "search and " : ""}read, as you${a.strategy === "pki-relay" ? ", through your browser" : ", with your access token"}.`;

function deadline<T>(app: AppConfig, p: Promise<T>): Promise<T> {
  // Room for one rate-limit retry plus the browser round trip; never unbounded.
  const ms = app.timeoutMs * 2 + 7000;
  let t: NodeJS.Timeout;
  return Promise.race([
    p.finally(() => clearTimeout(t)),
    new Promise<T>((_, rej) => { t = setTimeout(() => rej(new BrokerError("timeout", `${app.title ?? app.name} took too long and was skipped.`, app.name)), ms); }),
  ]);
}

function problem(app: AppConfig, e: unknown): SourceProblem {
  if (e instanceof BrokerError) return { source: app.name, kind: e.kind, message: e.message };
  console.error(JSON.stringify({ at: new Date().toISOString(), event: "adapter-crash", app: app.name, error: String((e as Error)?.stack ?? e) }));
  return { source: app.name, kind: "http", message: `${app.title ?? app.name} failed unexpectedly (${(e as Error)?.message ?? e}).` };
}

function log(user: string, op: string, extra: Record<string, unknown>) {
  console.log(JSON.stringify({ at: new Date().toISOString(), event: op, user, ...extra }));
}
