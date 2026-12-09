import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { AppConfig } from "./config.js";

/**
 * Per-person, per-connector consent. A grant can only be created by a click in the person's
 * own authenticated browser (see RelayHub "consent" messages); nothing the model sends can
 * create one. Grants expire and can be revoked from the same dialog.
 */
interface Grant { allowed: boolean; at: string; expires: string }
type Store = Record<string, Record<string, Grant>>; // user -> app -> grant

export class ConsentStore {
  private data: Store = {};
  constructor(private readonly file: string, private readonly defaultDays: number, private readonly apps: Record<string, AppConfig>) {
    try { this.data = JSON.parse(readFileSync(file, "utf8")); } catch { this.data = {}; }
  }

  check(user: string, app: string): "allowed" | "denied" | "unknown" {
    const g = this.data[user]?.[app];
    if (!g || Date.parse(g.expires) < Date.now()) return "unknown";
    return g.allowed ? "allowed" : "denied";
  }

  decide(user: string, app: string, allow: boolean, days?: number): void {
    if (!this.apps[app]) return;
    const d = Math.min(Math.max(days ?? this.defaultDays, 1), 365);
    (this.data[user] ??= {})[app] = {
      allowed: allow,
      at: new Date().toISOString(),
      // A "deny" is remembered for a day so the dialog doesn't nag; an allow lasts `days`.
      expires: new Date(Date.now() + (allow ? d : 1) * 86400_000).toISOString(),
    };
    this.save();
    console.log(JSON.stringify({ at: new Date().toISOString(), event: "consent", user, app, decision: allow ? "allow" : "deny", days: allow ? d : 1 }));
  }

  revoke(user: string, app: string): void {
    if (this.data[user]) delete this.data[user][app];
    this.save();
    console.log(JSON.stringify({ at: new Date().toISOString(), event: "consent-revoke", user, app }));
  }

  state(user: string) {
    return Object.values(this.apps).map((a) => ({
      name: a.name, title: a.title ?? a.name, baseUrl: a.baseUrl,
      status: this.check(user, a.name), expires: this.data[user]?.[a.name]?.expires ?? null,
    }));
  }

  private save(): void {
    mkdirSync(dirname(this.file), { recursive: true });
    const tmp = `${this.file}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.data, null, 1), { mode: 0o600 });
    renameSync(tmp, this.file); // atomic: a crash never leaves a half-written grants file
  }
}
