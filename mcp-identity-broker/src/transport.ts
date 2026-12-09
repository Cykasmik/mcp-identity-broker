import type { AppConfig } from "./config.js";
import { BrokerError } from "./errors.js";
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
}

export interface InResponse extends RawBody {
  status: number;
  headers: Record<string, string>;
  finalUrl: string;
  via: "direct" | "page" | "extension";
  notes: string[];
}

const TEXTUAL = /^(text\/|application\/([\w.+-]*\+)?(json|xml|javascript|x-www-form-urlencoded)|application\/(problem\+json|soap\+xml|atom\+xml|rss\+xml))/i;
export const isTextual = (ct: string) => !ct || TEXTUAL.test(ct);

export async function send(hub: RelayHub, user: string, app: AppConfig, req: OutRequest, auditHeader?: string): Promise<InResponse> {
  return app.strategy === "pki-relay" ? viaBrowser(hub, user, app, req, auditHeader) : direct(app, req);
}

// ---- direct ---------------------------------------------------------------------------------
async function direct(app: AppConfig, req: OutRequest): Promise<InResponse> {
  const title = app.title ?? app.name;
  let res: Response;
  try {
    res = await fetch(req.url, {
      method: req.method,
      headers: req.headers,
      body: req.body,
      redirect: "follow",
      signal: AbortSignal.timeout(app.timeoutMs),
    });
  } catch (e) {
    throw networkError(e, title, app.name, app.timeoutMs);
  }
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
    status: res.status, headers, contentType, bytes, finalUrl: res.url || req.url, via: "direct", notes: [],
    ...(textual ? { text: buf.toString("utf8") } : { base64: buf.toString("base64") }),
  };
}

function networkError(e: unknown, title: string, app: string, timeoutMs: number): BrokerError {
  const err = e as { name?: string; message?: string; cause?: { code?: string; message?: string } };
  if (err?.name === "TimeoutError" || err?.name === "AbortError")
    return new BrokerError("timeout", `${title} didn't answer within ${Math.round(timeoutMs / 1000)}s.`, app);
  const code = err?.cause?.code ?? "";
  const why = err?.cause?.message ?? err?.message ?? String(e);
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
      url: req.url, method: req.method, headers: req.headers, body: req.body, via: app.relay,
      auditHeader, sessionRefresh: app.sessionRefresh, loginUrl: app.loginUrl ?? app.baseUrl,
      maxBytes: app.maxBytes, timeoutMs: app.timeoutMs,
    });
    if (r.truncated) throw tooLarge(title, app, r.bytes);
    const notes: string[] = [];
    if (r.auditHeaderDropped) notes.push(`${title} rejected the audit header, so the request was sent without it.`);
    if (r.sessionRefreshed) notes.push(`${title}'s sign-in had expired and was renewed in the background.`);
    return {
      status: r.status, headers: r.headers, contentType: r.headers["content-type"] ?? "", text: r.text, base64: r.base64,
      bytes: r.bytes, finalUrl: r.finalUrl || req.url, via: r.via, notes,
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
