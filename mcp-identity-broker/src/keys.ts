import { createPrivateKey, createPublicKey, type KeyObject, sign as nodeSign } from "node:crypto";
import { readFileSync } from "node:fs";

/**
 * Keys the broker signs with: private_key_jwt client assertions and actor tokens for agents.
 *
 *   file:/path/key.pem            a PEM private key (EC P-256/384, RSA, Ed25519) on disk
 *   vault-transit:<key name>      HashiCorp Vault / OpenBao Transit: the private key never leaves
 *                                 the KMS; the broker sends it the bytes to sign. Key versions are
 *                                 published as separate kids, so rotating in the KMS just works.
 *
 * Every public key is published at /.well-known/jwks.json, so an authorization server can register
 * the broker by jwks_uri and pick up rotations itself instead of someone pasting keys into it.
 */
export type Alg = "ES256" | "ES384" | "ES512" | "RS256" | "PS256" | "EdDSA";
export interface Signer {
  readonly name: string;
  /** Current kid and alg (a KMS signer looks up its latest key version). */
  current(): Promise<{ kid: string; alg: Alg }>;
  /** Sign the JWS signing input with that kid; returns the JWS signature bytes. */
  sign(kid: string, input: Buffer): Promise<Buffer>;
  /** Public keys to publish (all live versions). */
  jwks(): Promise<JsonWebKey[]>;
}

const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");

/** Build and sign a compact JWS with any signer. */
export async function signJwt(signer: Signer, payload: Record<string, unknown>, typ = "JWT"): Promise<string> {
  const { kid, alg } = await signer.current();
  const input = `${b64u(JSON.stringify({ alg, kid, typ }))}.${b64u(JSON.stringify(payload))}`;
  return `${input}.${b64u(await signer.sign(kid, Buffer.from(input)))}`;
}

function algFor(k: KeyObject, rsaAlg: "RS256" | "PS256" = "RS256"): Alg {
  if (k.asymmetricKeyType === "ec") {
    const c = k.asymmetricKeyDetails?.namedCurve;
    return c === "secp384r1" ? "ES384" : c === "secp521r1" ? "ES512" : "ES256";
  }
  if (k.asymmetricKeyType === "ed25519") return "EdDSA";
  if (k.asymmetricKeyType === "rsa" || k.asymmetricKeyType === "rsa-pss") return rsaAlg;
  throw new Error(`unsupported key type ${k.asymmetricKeyType}`);
}

function nodeSignJws(alg: Alg, key: KeyObject, input: Buffer): Buffer {
  switch (alg) {
    case "ES256": return nodeSign("sha256", input, { key, dsaEncoding: "ieee-p1363" });
    case "ES384": return nodeSign("sha384", input, { key, dsaEncoding: "ieee-p1363" });
    case "ES512": return nodeSign("sha512", input, { key, dsaEncoding: "ieee-p1363" });
    case "RS256": return nodeSign("sha256", input, key);
    case "PS256": return nodeSign("sha256", input, { key, padding: 6 /* RSA_PKCS1_PSS_PADDING */, saltLength: 32 });
    case "EdDSA": return nodeSign(null, input, key);
  }
}

class FileSigner implements Signer {
  private key: KeyObject;
  private readonly alg: Alg;
  constructor(readonly name: string, private readonly file: string, private readonly kid: string, rsaAlg?: "RS256" | "PS256") {
    this.key = createPrivateKey(readFileSync(file, "utf8"));
    this.alg = algFor(this.key, rsaAlg);
  }
  async current() { return { kid: this.kid, alg: this.alg }; }
  async sign(_kid: string, input: Buffer) { return nodeSignJws(this.alg, this.key, input); }
  async jwks() {
    const j = createPublicKey(this.key).export({ format: "jwk" }) as JsonWebKey;
    return [{ ...j, kid: this.kid, alg: this.alg, use: "sig" } as JsonWebKey];
  }
}

// ---- HashiCorp Vault / OpenBao Transit ---------------------------------------------------------
/** Minimal Vault client: token from VAULT_TOKEN, or AppRole login (VAULT_ROLE_ID / VAULT_SECRET_ID). */
export class VaultClient {
  private token?: string;
  private tokenExp = 0;
  constructor(readonly addr = (process.env.VAULT_ADDR ?? "").replace(/\/+$/, ""), private readonly mount = process.env.VAULT_TRANSIT_MOUNT ?? "transit") {
    if (!this.addr) throw new Error("VAULT_ADDR is not set (needed for vault-transit keys)");
  }
  private async auth(): Promise<string> {
    if (process.env.VAULT_TOKEN) return process.env.VAULT_TOKEN;
    if (this.token && this.tokenExp > Date.now() + 30_000) return this.token;
    const r = await fetch(`${this.addr}/v1/auth/approle/login`, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ role_id: process.env.VAULT_ROLE_ID, secret_id: process.env.VAULT_SECRET_ID }) });
    const j = (await r.json()) as { auth?: { client_token: string; lease_duration: number }; errors?: string[] };
    if (!j.auth) throw new Error(`Vault AppRole login failed: ${(j.errors ?? []).join("; ") || r.status}`);
    this.token = j.auth.client_token;
    this.tokenExp = Date.now() + j.auth.lease_duration * 1000;
    return this.token;
  }
  async call<T>(method: string, path: string, body?: unknown): Promise<T> {
    const r = await fetch(`${this.addr}/v1/${this.mount}/${path}`, {
      method, headers: { "x-vault-token": await this.auth(), "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(10_000),
    });
    const j = (await r.json().catch(() => ({}))) as { data?: T; errors?: string[] };
    if (!r.ok || !j.data) throw new Error(`Vault ${path}: ${(j.errors ?? []).join("; ") || r.status}`);
    return j.data;
  }
}

type TransitKey = { type: string; latest_version: number; keys: Record<string, { public_key?: string } | number> };
const TRANSIT_ALG: Record<string, Alg> = { "ecdsa-p256": "ES256", "ecdsa-p384": "ES384", "ecdsa-p521": "ES512", ed25519: "EdDSA", "rsa-2048": "PS256", "rsa-3072": "PS256", "rsa-4096": "PS256" };

/**
 * After a rotation in the KMS, a new key version is published in the JWKS at once but only used
 * for signing once it has been public for JWKS_PUBLISH_LEAD_SEC (default 70 s, just over the
 * jwks.json max-age): servers that cached the old key set have refreshed by then, so nothing
 * signed with the new key is ever refused for an unknown kid.
 */
const LEAD_MS = Number(process.env.JWKS_PUBLISH_LEAD_SEC ?? 70) * 1000;
class TransitSigner implements Signer {
  private meta?: { at: number; k: TransitKey };
  private readonly seen = new Map<number, number>(); // version -> when the broker first published it
  private started = false;
  constructor(readonly name: string, private readonly key: string, private readonly vault: VaultClient) {}
  private async info(): Promise<TransitKey> {
    // Re-read every 10 s: a rotation in the KMS is picked up without a restart.
    if (!this.meta || Date.now() - this.meta.at > 10_000) {
      const k = await this.vault.call<TransitKey>("GET", `keys/${this.key}`);
      for (const v of Object.keys(k.keys).map(Number))
        if (!this.seen.has(v)) {
          // Versions that existed at startup count as already published.
          this.seen.set(v, this.started ? Date.now() : 0);
          if (this.started) console.log(JSON.stringify({ at: new Date().toISOString(), event: "signing-key-published", key: this.key, version: v }));
        }
      this.started = true;
      this.meta = { at: Date.now(), k };
    }
    return this.meta.k;
  }
  private alg(k: TransitKey): Alg {
    const a = TRANSIT_ALG[k.type];
    if (!a) throw new Error(`Vault transit key ${this.key} is ${k.type}; it must be an asymmetric signing key`);
    return a;
  }
  async current() {
    const k = await this.info();
    const ready = [...this.seen].filter(([, t]) => Date.now() - t >= LEAD_MS).map(([v]) => v).filter((v) => v <= k.latest_version);
    const v = ready.length ? Math.max(...ready) : k.latest_version;
    return { kid: `${this.key}-v${v}`, alg: this.alg(k) };
  }
  async sign(kid: string, input: Buffer) {
    const k = await this.info();
    const version = Number(/-v(\d+)$/.exec(kid)?.[1] ?? k.latest_version);
    const alg = this.alg(k);
    const d = await this.vault.call<{ signature: string }>("POST", `sign/${this.key}`, {
      input: input.toString("base64"), key_version: version, marshaling_algorithm: "jws",
      ...(alg === "PS256" ? { signature_algorithm: "pss", hash_algorithm: "sha2-256", salt_length: "hash" } : {}),
      ...(alg.startsWith("ES") ? { hash_algorithm: alg === "ES256" ? "sha2-256" : alg === "ES384" ? "sha2-384" : "sha2-512" } : {}),
    });
    const sig = d.signature.replace(/^vault:v\d+:/, "");
    return Buffer.from(sig, sig.includes("+") || sig.includes("/") ? "base64" : "base64url");
  }
  async jwks() {
    const k = await this.info();
    const alg = this.alg(k);
    return Object.entries(k.keys).flatMap(([v, x]) => typeof x === "object" && x.public_key
      ? [{ ...(createPublicKey(x.public_key).export({ format: "jwk" }) as JsonWebKey), kid: `${this.key}-v${v}`, alg, use: "sig" } as JsonWebKey] : []);
  }
}

// ---- registry ------------------------------------------------------------------------------------
const signers = new Map<string, Signer>();
let vaultClient: VaultClient | undefined;
export const vault = () => (vaultClient ??= new VaultClient());

/** A signer from a key spec ("file:/path", "vault-transit:name", or a bare path). Cached per spec. */
export function signer(spec: string, kid?: string): Signer {
  const id = `${spec}#${kid ?? ""}`;
  let s = signers.get(id);
  if (s) return s;
  const m = /^vault-transit:(.+)$/.exec(spec);
  if (m) s = new TransitSigner(spec, m[1], vault());
  else {
    const file = spec.replace(/^file:/, "");
    s = new FileSigner(spec, file, kid ?? file.split("/").pop()!.replace(/\.(pem|key)$/, ""));
  }
  signers.set(id, s);
  return s;
}

/** All public keys the broker signs with, de-duplicated by kid. */
export async function publishedJwks(): Promise<{ keys: JsonWebKey[] }> {
  const out = new Map<string, JsonWebKey>();
  for (const s of signers.values()) {
    try { for (const k of await s.jwks()) out.set(String((k as { kid?: string }).kid), k); }
    catch (e) { console.warn(JSON.stringify({ at: new Date().toISOString(), event: "jwks-key-unavailable", signer: s.name, error: (e as Error).message })); }
  }
  return { keys: [...out.values()] };
}
