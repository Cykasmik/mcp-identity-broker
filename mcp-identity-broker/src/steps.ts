import type { AppConfig, StepConfig } from "./config.js";
import { BrokerError } from "./errors.js";
import { decode, type Doc } from "./formats.js";
import { get } from "./map.js";
import { fillBody, fillRaw, fillUrl, type Vars } from "./templates.js";
import type { InResponse, OutRequest } from "./transport.js";

/**
 * Runs sign-in and per-request steps (login forms, API-key handshakes, SharePoint form digests,
 * ASP.NET viewstate, XSRF cookies) and pulls values out of each answer for the next one.
 */
export type Sender = (req: OutRequest & { readCookies?: string[] }) => Promise<InResponse & { cookies?: Record<string, string> }>;

export async function runSteps(app: AppConfig, steps: StepConfig[], vars: Vars, send: Sender, baseUrl: string): Promise<Vars> {
  const out: Vars = { ...vars };
  const title = app.title ?? app.name;
  for (const [i, s] of steps.entries()) {
    const url = new URL(fillUrl(s.path, out).replace(/^\/+/, ""), baseUrl + "/").toString();
    if (new URL(url).origin !== new URL(baseUrl).origin) throw new BrokerError("config", `${title}: step ${i + 1} points off the app's site.`, app.name);
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(s.headers ?? {})) headers[k] = fillRaw(v, out);
    const req: OutRequest & { readCookies?: string[] } = { url, method: s.method, headers };
    if (s.method === "POST") {
      const ct = s.contentType ?? "application/x-www-form-urlencoded";
      headers["Content-Type"] = ct;
      req.body = fillBody(s.body ?? "", out, ct);
    }
    const wantCookies = Object.values(s.extract ?? {}).filter((x) => x.startsWith("cookie:")).map((x) => x.slice(7));
    if (wantCookies.length) req.readCookies = wantCookies;
    const res = await send(req);
    if (res.status >= 400) throw new BrokerError(res.status === 401 || res.status === 403 ? "denied" : "http", `${title}: sign-in step ${i + 1} (${s.method} ${new URL(url).pathname}) was refused (${res.status}).`, app.name, { status: res.status });
    let doc: Doc | undefined;
    for (const [name, spec] of Object.entries(s.extract ?? {})) {
      const v = spec.startsWith("cookie:") ? res.cookies?.[spec.slice(7)]
        : spec.startsWith("header:") ? res.headers[spec.slice(7).toLowerCase()]
        : extract((doc ??= await decode(res, s.format)), spec);
      if (v === undefined || v === "")
        throw new BrokerError(spec.startsWith("cookie:") && res.via === "page" ? "extension_missing" : "http",
          spec.startsWith("cookie:") && res.via === "page"
            ? `${title} hands out a cookie the broker must read (${spec.slice(7)}); only the broker browser extension can do that.`
            : `${title}: couldn't find ${name} (${spec}) in the answer to step ${i + 1}. The app may have changed, or the sign-in didn't work.`,
          app.name);
      out[name] = v;
    }
  }
  return out;
}

export function extract(doc: Doc, spec: string): string | undefined {
  const [kind, ...rest] = spec.split(":");
  const arg = rest.join(":");
  const text = doc.kind === "html" ? doc.raw : doc.kind === "text" ? doc.text : doc.kind === "json" || doc.kind === "xml" ? JSON.stringify(doc.data) : "";
  switch (kind) {
    case "json":
    case "xml": {
      if (doc.kind !== "json" && doc.kind !== "xml") return undefined;
      const v = get(doc.data, arg);
      return v === undefined || v === null || typeof v === "object" ? undefined : String(v);
    }
    case "css": {
      if (doc.kind !== "html") return undefined;
      const at = arg.lastIndexOf("@");
      const [sel, attr] = at > 0 ? [arg.slice(0, at), arg.slice(at + 1)] : [arg, ""];
      const el = doc.root.querySelector(sel);
      const v = el ? (attr ? el.getAttribute(attr) : el.text.trim()) : undefined;
      return v ?? undefined;
    }
    case "regex": {
      const m = new RegExp(arg).exec(text);
      return m?.[1] ?? m?.[0];
    }
    default:
      throw new BrokerError("config", `Unknown extract spec '${spec}' (use json:, xml:, css:, regex:, header:, cookie:).`);
  }
}
