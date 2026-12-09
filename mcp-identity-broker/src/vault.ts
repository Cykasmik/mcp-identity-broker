import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Per-person secrets the broker must keep between calls: OAuth refresh tokens and DPoP keys,
 * passwords for password-only apps. Each record is sealed with AES-256-GCM under a key from
 * BROKER_VAULT_KEY (any string; it is hashed to 32 bytes), and the record's owner and app are
 * bound in as associated data, so a record copied to another person's slot won't open.
 *
 * Without BROKER_VAULT_KEY the broker still works, with a random key held only in memory: people
 * then reconnect after every restart. That is logged once at startup.
 */
type Sealed = { iv: string; tag: string; ct: string; at: string };

export class Vault {
  private data: Record<string, Record<string, Sealed>> = {};
  private readonly key: Buffer;
  readonly persistent: boolean;

  constructor(private readonly file: string, secret = process.env.BROKER_VAULT_KEY) {
    this.persistent = !!secret;
    this.key = secret ? createHash("sha256").update(`mcp-identity-broker vault\0${secret}`).digest() : randomBytes(32);
    if (!secret) console.warn(JSON.stringify({ at: new Date().toISOString(), event: "vault-ephemeral", message: "BROKER_VAULT_KEY is not set: connections are kept in memory only and are lost on restart" }));
    if (this.persistent) try { this.data = JSON.parse(readFileSync(file, "utf8")); } catch { this.data = {}; }
  }

  get<T>(user: string, slot: string): T | undefined {
    const s = this.data[user]?.[slot];
    if (!s) return undefined;
    try {
      const d = createDecipheriv("aes-256-gcm", this.key, Buffer.from(s.iv, "base64"));
      d.setAAD(Buffer.from(`${user}\0${slot}`));
      d.setAuthTag(Buffer.from(s.tag, "base64"));
      return JSON.parse(Buffer.concat([d.update(Buffer.from(s.ct, "base64")), d.final()]).toString("utf8")) as T;
    } catch {
      return undefined; // wrong key (rotated) or tampered: treat as not connected
    }
  }

  set(user: string, slot: string, value: unknown): void {
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.key, iv);
    c.setAAD(Buffer.from(`${user}\0${slot}`));
    const ct = Buffer.concat([c.update(JSON.stringify(value), "utf8"), c.final()]);
    (this.data[user] ??= {})[slot] = { iv: iv.toString("base64"), tag: c.getAuthTag().toString("base64"), ct: ct.toString("base64"), at: new Date().toISOString() };
    this.save();
  }

  delete(user: string, slot: string): void {
    if (!this.data[user]?.[slot]) return;
    delete this.data[user][slot];
    this.save();
  }

  has(user: string, slot: string): boolean { return this.get(user, slot) !== undefined; }

  private save(): void {
    if (!this.persistent) return;
    mkdirSync(dirname(this.file), { recursive: true });
    const tmp = `${this.file}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
    renameSync(tmp, this.file);
  }
}
