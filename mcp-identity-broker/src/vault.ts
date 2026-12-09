import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { vault as kmsClient } from "./keys.js";

/**
 * Per-person secrets the broker must keep between calls: OAuth refresh tokens and DPoP keys,
 * passwords for password-only apps. Each record is sealed with AES-256-GCM under a key from
 * BROKER_VAULT_KEY (any string; it is hashed to 32 bytes), and the record's owner and app are
 * bound in as associated data, so a record copied to another person's slot won't open.
 *
 * With BROKER_VAULT_KMS=vault-transit:<key> the data key is random and only ever stored wrapped by
 * the KMS (envelope encryption, as with AWS/Azure/GCP KMS or an HSM behind Vault): the file and
 * its key file together are useless without the KMS. The wrapped key is re-wrapped under the
 * KMS key's latest version at every start, so rotating the KMS key needs nothing else.
 *
 * Without either the broker still works, with a random key held only in memory: people then
 * reconnect after every restart. That is logged once at startup.
 */
type Sealed = { iv: string; tag: string; ct: string; at: string };

export class Vault {
  private data: Record<string, Record<string, Sealed>> = {};
  private key: Buffer;
  readonly persistent: boolean;
  readonly ready: Promise<void>;
  keySource: "env" | "kms" | "memory";

  constructor(private readonly file: string, secret = process.env.BROKER_VAULT_KEY, kms = process.env.BROKER_VAULT_KMS) {
    this.persistent = !!(secret || kms);
    this.keySource = kms ? "kms" : secret ? "env" : "memory";
    this.key = secret && !kms ? createHash("sha256").update(`mcp-identity-broker vault\0${secret}`).digest() : randomBytes(32);
    if (!this.persistent) console.warn(JSON.stringify({ at: new Date().toISOString(), event: "vault-ephemeral", message: "BROKER_VAULT_KEY / BROKER_VAULT_KMS not set: connections are kept in memory only and are lost on restart" }));
    this.ready = kms ? this.unwrap(kms) : Promise.resolve();
    if (this.persistent) try { this.data = JSON.parse(readFileSync(file, "utf8")); } catch { this.data = {}; }
  }

  /** Envelope encryption: fetch (or create) the data key, wrapped by the KMS. */
  private async unwrap(kms: string): Promise<void> {
    const m = /^vault-transit:(.+)$/.exec(kms);
    if (!m) throw new Error(`BROKER_VAULT_KMS must be vault-transit:<key>, got ${kms}`);
    const kmsKey = m[1], dekFile = `${this.file}.dek`;
    let wrapped: string | undefined;
    try { wrapped = JSON.parse(readFileSync(dekFile, "utf8")).wrapped; } catch { wrapped = undefined; }
    const k = kmsClient();
    if (wrapped) {
      const d = await k.call<{ plaintext: string }>("POST", `decrypt/${kmsKey}`, { ciphertext: wrapped });
      this.key = Buffer.from(d.plaintext, "base64");
      const r = await k.call<{ ciphertext: string }>("POST", `rewrap/${kmsKey}`, { ciphertext: wrapped }).catch(() => undefined);
      if (r && r.ciphertext !== wrapped) { this.writeDek(dekFile, kms, r.ciphertext); log("vault-dek-rewrapped", { kms }); }
    } else {
      const e = await k.call<{ ciphertext: string }>("POST", `encrypt/${kmsKey}`, { plaintext: this.key.toString("base64") });
      this.writeDek(dekFile, kms, e.ciphertext);
      log("vault-dek-created", { kms });
    }
    log("vault-kms", { kms, version: /^vault:v(\d+):/.exec(JSON.parse(readFileSync(dekFile, "utf8")).wrapped)?.[1] });
  }
  private writeDek(f: string, kms: string, wrapped: string) {
    mkdirSync(dirname(f), { recursive: true });
    writeFileSync(`${f}.tmp`, JSON.stringify({ kms, wrapped, at: new Date().toISOString() }), { mode: 0o600 });
    renameSync(`${f}.tmp`, f);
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

const log = (event: string, extra: Record<string, unknown>) => console.log(JSON.stringify({ at: new Date().toISOString(), event, ...extra }));
