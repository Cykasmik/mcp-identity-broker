import { createHash, randomBytes } from "node:crypto";
import express, { type Express } from "express";
import type { AppConfig } from "./config.js";
import { esc, page, type Tickets } from "./connect.js";
import { BrokerError } from "./errors.js";
import type { Vault } from "./vault.js";

/**
 * Apps that only know usernames and passwords (Basic, Digest, login forms, API-key logins).
 * The person types their OWN credentials for the app once, on a broker page in their browser;
 * they are sealed in the vault under their identity and used only for their calls. The model
 * never sees them, and they are never asked for in chat.
 */
export type Creds = { username?: string; password?: string };
const slot = (app: string) => `password:${app}`;

export class PasswordManager {
  private readonly schemes = new Map<string, "basic" | "digest">();          // what each app asked for
  private readonly digest = new Map<string, { realm: string; nonce: string; opaque?: string; qop?: string; algorithm?: string; nc: number }>();

  constructor(private readonly apps: Record<string, AppConfig>, private readonly vault: Vault, private readonly tickets: Tickets,
              private readonly onConnected: (user: string, app: string) => void) {}

  creds(user: string, app: AppConfig): Creds {
    const c = this.vault.get<Creds>(user, slot(app.name));
    if (!c) throw this.connectError(user, app, false);
    return c;
  }

  connectError(user: string, app: AppConfig, rejected: boolean): BrokerError {
    const url = this.tickets.issue(user, app, rejected ? "rejected" : "not_connected");
    return new BrokerError("connect_required", rejected
      ? `${app.title ?? app.name} didn't accept your saved sign-in (it may have changed). Open this link to update it, then ask again: ${url}`
      : `${app.title ?? app.name} needs your own username and password for it, once. Open this link to enter them (they're stored encrypted, only for you), then ask again: ${url}`,
      app.name, { connectUrl: url });
  }

  forget(user: string, app: string) { this.vault.delete(user, slot(app)); this.digest.delete(`${user}\0${app}`); }
  status(user: string, app: AppConfig) { return this.vault.has(user, slot(app.name)) ? "saved" : "not saved"; }

  /** Authorization header for the next request, if the scheme is known (Basic, or Digest after a challenge). */
  authorize(user: string, app: AppConfig, method: string, url: string): string | undefined {
    const scheme = app.password!.scheme === "basic" || app.password!.scheme === "digest" ? app.password!.scheme : this.schemes.get(app.name);
    if (!scheme || app.password!.scheme === "steps") return undefined;
    const c = this.creds(user, app);
    if (scheme === "basic") return `Basic ${Buffer.from(`${c.username ?? ""}:${c.password ?? ""}`).toString("base64")}`;
    const d = this.digest.get(`${user}\0${app.name}`);
    if (!d) return undefined;
    d.nc++;
    const H = (s: string) => createHash(/sha-?256/i.test(d.algorithm ?? "") ? "sha256" : "md5").update(s).digest("hex");
    const u = new URL(url);
    const uri = u.pathname + u.search;
    const nc = d.nc.toString(16).padStart(8, "0");
    const cnonce = randomBytes(8).toString("hex");
    const ha1 = H(`${c.username}:${d.realm}:${c.password}`), ha2 = H(`${method}:${uri}`);
    const qop = d.qop?.split(",").map((s) => s.trim()).includes("auth") ? "auth" : undefined;
    const response = qop ? H(`${ha1}:${d.nonce}:${nc}:${cnonce}:${qop}:${ha2}`) : H(`${ha1}:${d.nonce}:${ha2}`);
    const q = (v: string | undefined) => String(v ?? "").replace(/["\\\r\n]/g, (ch) => (ch === "\r" || ch === "\n" ? "" : `\\${ch}`));
    return `Digest username="${q(c.username)}", realm="${q(d.realm)}", nonce="${q(d.nonce)}", uri="${uri}", response="${response}"`
      + `${d.algorithm ? `, algorithm=${d.algorithm}` : ""}${d.opaque ? `, opaque="${d.opaque}"` : ""}${qop ? `, qop=${qop}, nc=${nc}, cnonce="${cnonce}"` : ""}`;
  }

  /**
   * Learn from a 401 challenge. Returns true when it's worth retrying: a first challenge, a
   * different scheme than assumed, or a Digest nonce that went stale.
   */
  learn(user: string, app: AppConfig, www: string | undefined, hadAuth: boolean): boolean {
    if (!www || app.password!.scheme === "steps") return false;
    const digest = /(^|,\s*)Digest\s/i.exec(www) ? www.slice(www.search(/Digest\s/i)) : undefined;
    if (digest && app.password!.scheme !== "basic") {
      const p: Record<string, string> = {};
      for (const m of digest.slice(7).matchAll(/(\w+)=(?:"([^"]*)"|([^,\s]*))/g)) p[m[1].toLowerCase()] = m[2] ?? m[3];
      const key = `${user}\0${app.name}`;
      const stale = /^true$/i.test(p.stale ?? "");
      const had = this.digest.get(key);
      this.schemes.set(app.name, "digest");
      this.digest.set(key, { realm: p.realm ?? "", nonce: p.nonce ?? "", opaque: p.opaque, qop: p.qop, algorithm: p.algorithm, nc: 0 });
      return !hadAuth || stale || !had;
    }
    if (/^\s*Basic\b|,\s*Basic\b/i.test(www) && app.password!.scheme !== "digest") {
      const first = this.schemes.get(app.name) !== "basic";
      this.schemes.set(app.name, "basic");
      return !hadAuth || first;
    }
    return false;
  }

  // ---- the person's browser: enter their credentials for one app --------------------------------
  routes(web: Express): void {
    web.get("/connect/:ticket", (req, res) => {
      const t = this.tickets.peek(String(req.params.ticket));
      const app = t && this.apps[t.app];
      if (!t || !app) return void res.status(410).type("html").send(page("Link expired", `<h1>This link has expired</h1><p>Ask the assistant again for a fresh one.</p>`));
      const labels = { username: "Username", password: "Password", ...(app.password?.labels ?? {}) };
      const fields = app.password?.fields ?? ["username", "password"];
      res.set("Cache-Control", "no-store").type("html").send(page(`Connect ${app.title ?? app.name}`, `<h1>Connect ${esc(app.title ?? app.name)}</h1>
        <p>For <span class="who">${esc(t.user)}</span>. If that isn't you, close this page.</p>
        <p>Enter <b>your own</b> sign-in for ${esc(new URL(app.baseUrl).host)}. It's stored encrypted and used only when you ask the assistant about this app.</p>
        <form method="post" autocomplete="off">${fields.map((f) => `<label for="${f}">${esc(labels[f] ?? f)}</label><input id="${f}" name="${f}" type="${f === "password" ? "password" : "text"}" required>`).join("")}
        <button id="save">Connect</button></form>`));
    });
    web.post("/connect/:ticket", express.urlencoded({ extended: false, limit: "8kb" }), (req, res) => {
      const t = this.tickets.take(String(req.params.ticket));
      const app = t && this.apps[t.app];
      if (!t || !app) return void res.status(410).type("html").send(page("Link expired", `<h1>This link has expired</h1><p>Ask the assistant again for a fresh one.</p>`));
      const c: Creds = { username: String(req.body.username ?? "") || undefined, password: String(req.body.password ?? "") || undefined };
      this.vault.set(t.user, slot(app.name), c);
      this.digest.delete(`${t.user}\0${app.name}`);
      console.log(JSON.stringify({ at: new Date().toISOString(), event: "password-saved", user: t.user, app: app.name }));
      this.onConnected(t.user, app.name);
      res.set("Cache-Control", "no-store").type("html").send(page("Connected", `<h1>${esc(app.title ?? app.name)} is connected</h1><p>You can close this window and go back to LibreChat.</p>`, 2500));
    });
  }
}
