import { readFileSync, statSync } from "node:fs";
import { rootCertificates } from "node:tls";
import { Agent, type Dispatcher, ProxyAgent, fetch as ufetch } from "undici";
import type { AppConfig } from "./config.js";

/**
 * The broker's own HTTP client for direct calls. Adds what legacy estates need and Node's fetch
 * doesn't do on its own: a forward proxy that wants credentials, a client certificate for the
 * broker's workload identity, and a cookie jar that survives redirects (login flows set cookies
 * on the 302, which a following fetch throws away).
 */
type Tls = NonNullable<AppConfig["tls"]>;
const dispatchers = new Map<string, { key: string; d: Dispatcher }>();
let extraCa: string | undefined;
try { extraCa = process.env.NODE_EXTRA_CA_CERTS ? readFileSync(process.env.NODE_EXTRA_CA_CERTS, "utf8") : undefined; } catch { extraCa = undefined; }

const mtime = (f?: string) => { try { return f ? statSync(f).mtimeMs : 0; } catch { return -1; } };

// ---- certificate revocation lists ----------------------------------------------------------------
const crls = new Map<string, { pem: string; next: number }>();
const CRL_REFRESH_MS = 15 * 60_000; // CAs publish more often than they promise in nextUpdate; recheck every 15 min
const toPem = (b: Buffer) => b.toString("latin1").includes("-----BEGIN X509 CRL-----") ? b.toString("latin1")
  : `-----BEGIN X509 CRL-----\n${b.toString("base64").replace(/(.{64})/g, "$1\n")}\n-----END X509 CRL-----\n`;

/** Fetch (or refresh) the CRLs an app's TLS settings name. Fails closed: no CRL, no connection. */
export async function ensureCrls(app: Pick<AppConfig, "name" | "tls">): Promise<void> {
  for (const u of app.tls?.crlUrls ?? []) {
    const hit = crls.get(u);
    if (hit && hit.next > Date.now()) continue;
    try {
      const r = await ufetch(u, { signal: AbortSignal.timeout(10_000) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const pem = toPem(Buffer.from(await r.arrayBuffer()));
      crls.set(u, { pem, next: Date.now() + CRL_REFRESH_MS });
      console.log(JSON.stringify({ at: new Date().toISOString(), event: "crl-fetched", app: app.name, url: u }));
    } catch (e) {
      if (!hit) throw Object.assign(new Error(`couldn't fetch the revocation list ${u} (${(e as Error).message})`), { cause: { code: "CRL_UNAVAILABLE" } });
      // Keep using the last good CRL a little longer rather than failing every call.
      crls.set(u, { pem: hit.pem, next: Date.now() + 60_000 });
    }
  }
}
function crlList(t: Tls): string[] {
  const out: string[] = [];
  for (const f of t.crlFiles ?? []) out.push(toPem(readFileSync(f)));
  for (const u of t.crlUrls ?? []) { const c = crls.get(u); if (c) out.push(c.pem); }
  return out;
}

/**
 * The undici dispatcher for an app's direct calls: proxy, client certificate (re-read when the
 * files change, so SPIFFE / cert-manager rotation needs no restart), per-app CA and CRLs.
 */
export function dispatcherFor(app: Pick<AppConfig, "name" | "proxy" | "tls">): Dispatcher | undefined {
  if (!app.proxy && !app.tls) return undefined;
  const t = app.tls;
  const key = t ? [mtime(t.certFile), mtime(t.keyFile), mtime(t.caFile), ...(t.crlFiles ?? []).map(mtime), ...(t.crlUrls ?? []).map((u) => crls.get(u)?.pem.length ?? 0)].join(":") : "";
  const hit = dispatchers.get(app.name);
  if (hit && hit.key === key) return hit.d;
  const ca = t?.caFile ? readFileSync(t.caFile, "utf8") : extraCa ? [extraCa, ...rootCertificates] : undefined; // passing `ca` replaces the defaults
  const crl = t ? crlList(t) : [];
  const tlsOpts = {
    ...(t?.certFile && t.keyFile ? { cert: readFileSync(t.certFile, "utf8"), key: readFileSync(t.keyFile, "utf8") } : {}),
    ...(ca ? { ca } : {}),
    ...(crl.length ? { crl } : {}),
  };
  let d: Dispatcher;
  if (app.proxy) {
    const user = app.proxy.usernameEnv ? process.env[app.proxy.usernameEnv] : undefined;
    const pass = app.proxy.passwordEnv ? process.env[app.proxy.passwordEnv] : undefined;
    d = new ProxyAgent({
      uri: app.proxy.url,
      ...(user ? { token: `Basic ${Buffer.from(`${user}:${pass ?? ""}`).toString("base64")}` } : {}),
      requestTls: tlsOpts,
    });
  } else d = new Agent({ connect: tlsOpts });
  if (hit) {
    // Let in-flight requests on the old certificate finish.
    setTimeout(() => void hit.d.close().catch(() => undefined), 30_000).unref();
    console.log(JSON.stringify({ at: new Date().toISOString(), event: "tls-reloaded", app: app.name }));
  }
  dispatchers.set(app.name, { key, d });
  return d;
}

export class CookieJar {
  private readonly jar = new Map<string, Map<string, string>>(); // origin -> name -> value
  header(url: string): string | undefined {
    const m = this.jar.get(new URL(url).origin);
    return m && m.size ? [...m].map(([k, v]) => `${k}=${v}`).join("; ") : undefined;
  }
  store(url: string, setCookies: string[]): void {
    const origin = new URL(url).origin;
    const m = this.jar.get(origin) ?? new Map<string, string>();
    for (const sc of setCookies) {
      const [pair, ...attrs] = sc.split(";");
      const i = pair.indexOf("=");
      if (i < 1) continue;
      const name = pair.slice(0, i).trim(), value = pair.slice(i + 1).trim();
      const gone = attrs.some((a) => /^\s*max-age\s*=\s*(0|-\d+)\s*$/i.test(a)) || attrs.some((a) => /^\s*expires\s*=/i.test(a) && Date.parse(a.split("=")[1]) < Date.now());
      if (gone || !value) m.delete(name); else m.set(name, value);
    }
    this.jar.set(origin, m);
  }
  get(url: string, name: string): string | undefined { return this.jar.get(new URL(url).origin)?.get(name); }
  clear(): void { this.jar.clear(); }
}

export interface HttpResult { res: Response; finalUrl: string }

/**
 * fetch with: optional proxy/client-cert dispatcher, optional cookie jar, redirects followed by
 * hand (max 10) so cookies set along the way are kept, and a 303/302-after-POST turned into GET.
 */
export async function request(app: Pick<AppConfig, "name" | "proxy" | "tls">, url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }, jar?: CookieJar): Promise<HttpResult> {
  await ensureCrls(app);
  const dispatcher = dispatcherFor(app);
  let method = init.method, body = init.body, cur = url;
  const headers = { ...init.headers };
  for (let hop = 0; hop < 10; hop++) {
    const h: Record<string, string> = { ...headers };
    const ck = jar?.header(cur);
    if (ck) h["Cookie"] = h["Cookie"] ? `${h["Cookie"]}; ${ck}` : ck;
    const res = (await ufetch(cur, { method, headers: h, body, redirect: "manual", signal: init.signal, ...(dispatcher ? { dispatcher } : {}) })) as unknown as Response;
    if (jar) jar.store(cur, (res.headers as unknown as { getSetCookie(): string[] }).getSetCookie?.() ?? []);
    const loc = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && loc) {
      await res.body?.cancel().catch(() => undefined);
      const next = new URL(loc, cur);
      // Credentials never follow a redirect to another origin.
      if (next.origin !== new URL(cur).origin) for (const k of Object.keys(headers)) if (/^(authorization|x-.*token.*|cookie)$/i.test(k)) delete headers[k];
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST")) { method = "GET"; body = undefined; delete headers["Content-Type"]; }
      cur = next.toString();
      continue;
    }
    return { res, finalUrl: cur };
  }
  throw Object.assign(new Error("too many redirects"), { cause: { code: "TOO_MANY_REDIRECTS" } });
}

/** A fetch function bound to an app's dispatcher, for libraries that accept one (openid-client). */
export function fetchFor(app: Pick<AppConfig, "name" | "proxy" | "tls">): typeof fetch {
  return (async (input: any, init?: any) => {
    await ensureCrls(app);
    const dispatcher = dispatcherFor(app); // per call: picks up rotated certificates
    return ufetch(input, { ...(init ?? {}), ...(dispatcher ? { dispatcher } : {}) });
  }) as unknown as typeof fetch;
}
