import type { AppConfig } from "./config.js";
import { BrokerError } from "./errors.js";
import { type CookieJar, request } from "./httpx.js";
import type { RawBody } from "./formats.js";
import { type RelayHub, RelayError } from "./relay/hub.js";

/**
 * Moves one HTTP request to an app and back, either directly from the broker (apps that take
 * the person's own token) or through the person's browser (apps that trust only the browser).
 * Both paths return the same shape and fail with the same classified errors.
 */
export interface OutRequest {
  url: string;
  method: "GET" | "POST";
  headers: Record<string, string>;
  body?: string;
  readCookies?: string[];   // browser relay (extension): also return these cookies' values
}

export interface InResponse extends RawBody {
  status: number;
  headers: Record<string, string>;
  finalUrl: string;
  via: "direct" | "page" | "extension";
  notes: string[];
  cookies?: Record<string, string>;
}

const TEXTUAL = /^(text\/|application\/([\w.+-]*\+)?(json|xml|javascript|x-www-form-urlencoded)|application\/(problem\+json|soap\+xml|atom\+xml|rss\+xml))/i;
export const isTextual = (ct: string) => !ct || TEXTUAL.test(ct);

export async function send(hub: RelayHub, user: string, app: AppConfig, req: OutRequest, auditHeader?: string, jar?: CookieJar): Promise<InResponse> {
  return app.strategy === "pki-relay" ? viaBrowser(hub, user, app, req, auditHeader) : direct(app, req, jar);
}

// ---- direct ---------------------------------------------------------------------------------
export async function direct(app: AppConfig, req: OutRequest, jar?: CookieJar): Promise<InResponse> {
  const title = app.title ?? app.name;
  let res: Response, finalUrl: string;
  try {
    ({ res, finalUrl } = await request(app, req.url, { method: req.method, headers: req.headers, body: req.body, signal: AbortSignal.timeout(app.timeoutMs) }, jar));
  } catch (e) {
    throw networkError(e, title, app.name, app.timeoutMs);
  }
  const out = await readResponse(app, res, finalUrl);
  if (req.readCookies && jar) out.cookies = Object.fromEntries(req.readCookies.map((n) => [n, jar.get(finalUrl, n) ?? ""]));
  return out;
}

/** Read a response with a hard size cap (some apps lie about, or omit, Content-Length). */
export async function readResponse(app: AppConfig, res: Response, finalUrl: string): Promise<InResponse> {
  const title = app.title ?? app.name;
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => (headers[k] = v));
  const contentType = headers["content-type"] ?? "";
  const declared = Number(headers["content-length"]);
  if (declared > app.maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge(title, app, declared);
  }
  // Read with a hard cap: some apps lie about (or omit) Content-Length.
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    const reader = res.body?.getReader();
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > app.maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw tooLarge(title, app, bytes);
      }
      chunks.push(value);
    }
  } catch (e) {
    if (e instanceof BrokerError) throw e;
    throw networkError(e, title, app.name, app.timeoutMs);
  }
  const buf = Buffer.concat(chunks);
  const textual = isTextual(contentType);
  return {
    status: res.status, headers, contentType, bytes, finalUrl, via: "direct", notes: [],
    ...(textual ? { text: buf.toString("utf8") } : { base64: buf.toString("base64") }),
  };
}

export function networkError(e: unknown, title: string, app: string, timeoutMs: number): BrokerError {
  const err = e as { name?: string; message?: string; cause?: { code?: string; message?: string } };
  if (err?.name === "TimeoutError" || err?.name === "AbortError")
    return new BrokerError("timeout", `${title} didn't answer within ${Math.round(timeoutMs / 1000)}s.`, app);
  const code = err?.cause?.code ?? "";
  const why = err?.cause?.message ?? err?.message ?? String(e);
  if (/407|proxy auth/i.test(code + why))
    return new BrokerError("unreachable", `The proxy in front of ${title} refused the broker's proxy credentials (407).`, app);
  if (/CERT_REVOKED|certificate revoked/i.test(code + why))
    return new BrokerError("unreachable", `${title}'s server certificate has been revoked by its CA, so the broker won't send anything to it. Tell the app's owner.`, app);
  if (/CRL_UNAVAILABLE|UNABLE_TO_GET_CRL|unable to get certificate CRL/i.test(code + why))
    return new BrokerError("unreachable", `Couldn't check whether ${title}'s certificate has been revoked (${why}), so the broker didn't connect.`, app);
  if (/CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(code + why))
    return new BrokerError("unreachable", `Couldn't set up a secure connection to ${title} (${code || why}). The broker may not trust the app's certificate authority (NODE_EXTRA_CA_CERTS).`, app);
  return new BrokerError("unreachable", `Couldn't reach ${title} (${code || why}).`, app);
}

const tooLarge = (title: string, app: AppConfig, bytes: number) =>
  new BrokerError("too_large", `${title} returned ${Math.round(bytes / 1024)} KB, over the ${Math.round(app.maxBytes / 1024)} KB limit for this connector.`, app.name);

// ---- through the person's browser -------------------------------------------------------------
async function viaBrowser(hub: RelayHub, user: string, app: AppConfig, req: OutRequest, auditHeader?: string): Promise<InResponse> {
  const title = app.title ?? app.name;
  try {
    const r = await hub.dispatch(user, {
      url: req.url, method: req.method, headers: req.headers, body: req.body, via: app.appToken || req.readCookies ? "extension" : app.relay,
      auditHeader, sessionRefresh: app.sessionRefresh, loginUrl: app.loginUrl ?? app.baseUrl,
      maxBytes: app.maxBytes, timeoutMs: app.timeoutMs, interactive: app.interactive, readCookies: req.readCookies,
      appToken: app.appToken,
    });
    if (r.truncated) throw tooLarge(title, app, r.bytes);
    const notes: string[] = [];
    if (r.auditHeaderDropped) notes.push(`${title} rejected the audit header, so the request was sent without it.`);
    if (r.sessionRefreshed) notes.push(`${title}'s sign-in had expired and was renewed in the background.`);
    if (r.interacted) notes.push(`${title} needed you to finish signing in, in the tab the extension opened.`);
    return {
      status: r.status, headers: r.headers, contentType: r.headers["content-type"] ?? "", text: r.text, base64: r.base64,
      bytes: r.bytes, finalUrl: r.finalUrl || req.url, via: r.via, notes, cookies: r.cookies,
    };
  } catch (e) {
    if (e instanceof BrokerError) throw e;
    if (e instanceof RelayError) throw relayToBroker(e, title, app);
    throw e;
  }
}

function relayToBroker(e: RelayError, title: string, app: AppConfig): BrokerError {
  const origin = new URL(app.baseUrl).origin;
  switch (e.kind) {
    case "offline":
    case "extension_missing":
    case "timeout":
      return new BrokerError(e.kind, e.message, app.name);
    case "interaction_required":
      return new BrokerError("interaction_required", `${title} needs you to finish signing in (a code, passkey or account choice). The extension showed you its sign-in tab; finish there, then ask again.`, app.name, { loginUrl: app.loginUrl ?? origin });
    case "cors":
      return new BrokerError("cors", `${title} is reachable from your browser but doesn't let the LibreChat page read it (CORS). Either its owner allows the LibreChat origin with credentials, or install the broker browser extension.`, app.name);
    case "mixed_content":
      return new BrokerError("mixed_content", `${title} is plain http:// and LibreChat is https://, so the browser blocks the request. The app needs https, or use the broker browser extension.`, app.name);
    case "login_required":
      return new BrokerError("login_required", `${title} wants you to sign in again. Open ${app.loginUrl ?? origin} in a browser tab, sign in, then ask again.`, app.name, { loginUrl: app.loginUrl ?? origin });
    case "too_large":
      return tooLarge(title, app, Number(e.detail?.bytes) || app.maxBytes);
    case "blocked_host":
      return new BrokerError("config", `Your browser agent refused ${title}: its address isn't on the extension's allowed list. The extension needs updating with this app.`, app.name);
    default:
      return new BrokerError("unreachable", `Your browser couldn't reach ${title}: ${e.message}. This usually means the certificate wasn't presented (wrong/missing cert, PIN prompt cancelled) or the app is down.`, app.name);
  }
}
