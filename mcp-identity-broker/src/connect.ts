import { randomBytes } from "node:crypto";
import type { AppConfig } from "./config.js";

/**
 * Connect tickets: short-lived, single-use links that let a person connect an app (OAuth sign-in,
 * or typing their own password for a password-only app) in their own browser. A ticket is bound
 * to the person it was made for; whatever is connected with it is stored for that person only.
 */
export interface Ticket { user: string; app: string; acr?: string; scope?: string; reason: string; exp: number }

export class Tickets {
  private readonly t = new Map<string, Ticket>();
  constructor(readonly publicUrl: string) {}

  issue(user: string, app: AppConfig, reason: string, acr?: string, scope?: string): string {
    this.sweep();
    // Reuse a live ticket for the same person/app/acr/scope, so repeated calls don't pile up links.
    for (const [id, x] of this.t) if (x.user === user && x.app === app.name && x.acr === acr && x.scope === scope && x.exp - Date.now() > 120_000) return this.url(app, id);
    const id = randomBytes(24).toString("base64url");
    this.t.set(id, { user, app: app.name, acr, scope, reason, exp: Date.now() + 15 * 60_000 });
    return this.url(app, id);
  }
  private url(app: AppConfig, id: string) {
    return `${this.publicUrl}/${app.strategy === "oauth" ? "oauth/start" : "connect"}/${id}`;
  }
  peek(id: string): Ticket | undefined { this.sweep(); return this.t.get(id); }
  take(id: string): Ticket | undefined { const x = this.peek(id); this.t.delete(id); return x; }
  private sweep() { const now = Date.now(); for (const [id, x] of this.t) if (x.exp < now) this.t.delete(id); }
}

export const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export function page(title: string, body: string, closeAfterMs?: number): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'">
<style>body{font:15px/1.5 system-ui,sans-serif;background:#f6f7f9;color:#1d2330;display:grid;place-items:center;min-height:100vh;margin:0}
main{background:#fff;border:1px solid #e3e6eb;border-radius:12px;padding:28px;max-width:420px;width:100%;box-sizing:border-box}
h1{font-size:19px;margin:0 0 8px}p{margin:8px 0}.who{background:#f1f4f8;border-radius:8px;padding:8px 10px}.err{color:#b42318}
label{display:block;margin-top:12px;font-weight:600}input{width:100%;box-sizing:border-box;padding:9px;border:1px solid #cdd3db;border-radius:8px;font:inherit}
button{margin-top:16px;width:100%;padding:10px;border:0;border-radius:8px;background:#2459d6;color:#fff;font:inherit;font-weight:600;cursor:pointer}</style></head>
<body><main>${body}</main>${closeAfterMs ? `<script>setTimeout(function(){window.close()},${closeAfterMs})</script>` : ""}</body></html>`;
}
