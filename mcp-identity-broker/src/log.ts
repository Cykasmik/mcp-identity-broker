/**
 * The broker's only way to write logs: one JSON object per line on stdout/stderr.
 *
 * Every field passes through `redact` first, so secrets can't reach the logs by accident:
 *  - fields whose name says secret (token, password, secret, assertion, cookie, authorization, ...)
 *    are replaced, whatever they hold;
 *  - JWTs, "Bearer ..." values and "password=..."-style pairs inside any string are masked;
 *  - URLs lose their query string and fragment (codes, states and tokens travel there);
 *  - strings are capped, and stack traces are only kept with LOG_LEVEL=debug.
 * Newlines and quotes can't forge extra log lines: JSON.stringify escapes them.
 *
 * An eslint rule (no-console) keeps every other module going through here.
 */

type Level = "debug" | "info" | "warn" | "error";
const ORDER: Record<Level, number> = { debug: 10, info: 20, warn: 30, error: 40 };
const threshold = (): number => ORDER[(process.env.LOG_LEVEL as Level) ?? "info"] ?? ORDER.info;

const SECRET_KEY = /(^|_|-|\b)(token|access_?token|refresh_?token|id_?token|password|passwd|secret|client_?secret|assertion|authorization|cookie|set-cookie|code_?verifier|private_?key|dek|api_?key|session_?id|otp|totp)s?$/i;
const MAX_STRING = 1000;

/** Mask secrets inside one string value. */
export function scrub(s: string): string {
  let out = s
    .replace(/eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g, "[jwt]")
    .replace(/\b(Bearer|DPoP|Basic|Negotiate|NTLM)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 [redacted]")
    .replace(/\b((?:access_|refresh_|id_)?token|password|passwd|secret|client_secret|code|code_verifier|assertion|api_?key)=([^&\s"']+)/gi, "$1=[redacted]")
    .replace(/\bhttps?:\/\/[^\s"'<>]+/gi, (u) => stripUrl(u));
  if (out.length > MAX_STRING) out = `${out.slice(0, MAX_STRING)}…[${out.length - MAX_STRING} more]`;
  return out;
}

/** Keep scheme, host, port and path of a URL; drop credentials, query and fragment. */
export function stripUrl(u: string): string {
  try {
    const x = new URL(u);
    const q = x.search || x.hash ? "?…" : "";
    return `${x.protocol}//${x.host}${x.pathname}${q}`;
  } catch {
    return u.replace(/[?#].*$/, "?…");
  }
}

export function redact(v: unknown, key = "", depth = 0): unknown {
  if (key && SECRET_KEY.test(key) && v !== undefined && v !== null && typeof v !== "boolean") return "[redacted]";
  if (typeof v === "string") return scrub(v);
  if (v instanceof Error) return errorFields(v);
  if (depth > 6) return "[deep]";
  if (Array.isArray(v)) return v.slice(0, 50).map((x) => redact(x, "", depth + 1));
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) out[k] = redact(x, k, depth + 1);
    return out;
  }
  return v;
}

function errorFields(e: Error): Record<string, unknown> {
  const f: Record<string, unknown> = { name: e.name, message: scrub(e.message) };
  const code = (e as { code?: unknown }).code;
  if (code !== undefined) f.code = String(code);
  if (threshold() <= ORDER.debug && e.stack) f.stack = scrub(e.stack);
  else if (e.stack) f.at = scrub(e.stack.split("\n").find((l) => l.trim().startsWith("at ")) ?? "").trim();
  return f;
}

export function log(event: string, fields: Record<string, unknown> = {}, level: Level = "info"): void {
  if (ORDER[level] < threshold()) return;
  const line = JSON.stringify({ at: new Date().toISOString(), level, event, ...(redact(fields) as Record<string, unknown>) });
  // eslint-disable-next-line no-console
  (level === "error" || level === "warn" ? console.error : console.log)(line);
}

export const warn = (event: string, fields: Record<string, unknown> = {}): void => log(event, fields, "warn");
export const error = (event: string, fields: Record<string, unknown> = {}): void => log(event, fields, "error");
export const debug = (event: string, fields: Record<string, unknown> = {}): void => log(event, fields, "debug");
