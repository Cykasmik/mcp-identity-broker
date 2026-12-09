/**
 * Request templating. Each placeholder is encoded exactly once, for the place it lands:
 *   path/query string -> URL-encoded;  JSON body -> JSON string escaping;  XML body -> XML escaping;
 *   form body -> form-encoded (write the template's own field names already encoded).
 * (The original broker URL-encoded {query} inside CQL and then encoded the CQL again, which broke
 * every multi-word Confluence search.)
 */

export type Vars = Record<string, string | number | undefined>;

/** CQL string literal content: escape backslash and double quote. */
export const cqlEscape = (s: string) => s.replace(/\\/g, "\\\\").replace(/"/g, '\\"');

export function fillRaw(t: string, vars: Vars, esc: (s: string) => string = (s) => s): string {
  return t.replace(/\{(\w+)\}/g, (_, k) => (vars[k] === undefined ? "" : esc(String(vars[k]))));
}

export const fillUrl = (t: string, vars: Vars) => fillRaw(t, vars, encodeURIComponent);

export function fillBody(t: string, vars: Vars, contentType = ""): string {
  if (/json/i.test(contentType)) return fillRaw(t, vars, (s) => JSON.stringify(s).slice(1, -1));
  if (/x-www-form-urlencoded/i.test(contentType)) return fillRaw(t, vars, encodeURIComponent);
  if (/xml|soap/i.test(contentType))
    return fillRaw(t, vars, (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;"));
  return fillRaw(t, vars);
}

/** Resolve a possibly-relative link against the app's base URL. */
export function absolute(base: string, href: string | undefined): string | undefined {
  if (!href) return undefined;
  try {
    return new URL(href, base + "/").toString();
  } catch {
    return undefined;
  }
}

/** Set or replace a query parameter on a path that may already have one. */
export function withParam(pathOrUrl: string, key: string, value: string | number): string {
  const u = new URL(pathOrUrl, "http://x");
  u.searchParams.set(key, String(value));
  return /^https?:/i.test(pathOrUrl) ? u.toString() : u.pathname + u.search;
}
