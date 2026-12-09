import { createHmac, timingSafeEqual } from "node:crypto";
import { createRemoteJWKSet, errors as joseErrors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";

/**
 * Caller identity. The broker never trusts a client-supplied user id: every MCP call and every
 * relay socket must carry a token the broker verifies itself. Both sides resolve to the same
 * canonical key (lower-cased email), so a tool call can only ever be relayed to the browser of
 * the person who made it.
 *
 * MCP calls are an OAuth-protected resource (MCP authorization spec, RFC 9728): the broker
 * publishes its protected-resource metadata, and when BROKER_RESOURCE is set it requires its own
 * identifier in the token's audience (a token minted for some other API can't be replayed here).
 * Keys come from each trusted issuer's JWKS: any of RS/PS/ES/EdDSA, rotation picked up by kid,
 * with a cooldown so a flood of made-up kids can't make the broker hammer the IdP.
 */
export interface Identity {
  key: string;      // canonical user key used to pair MCP calls with relay sockets
  subject: string;  // token subject, for audit
  via: "oidc" | "librechat";
  issuer?: string;
  scopes?: string[];
  agent?: string;   // the token's own actor claim, if the IdP issued it to an agent
}
export type VerifyResult = { ok: true; who: Identity } | { ok: false; error: "invalid_token" | "insufficient_scope"; reason: string };

const csv = (v: string | undefined) => (v ?? "").split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
const ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"];

export interface VerifierOptions {
  issuers: string[];        // trusted issuers (OIDC_ISSUER, comma-separated)
  clients: string[];        // LibreChat's client id(s): azp or aud must name one (OIDC_CLIENT_ID)
  resource?: string;        // the broker's own resource identifier, required in aud (BROKER_RESOURCE)
  scopes: string[];         // scopes every MCP call needs (BROKER_REQUIRED_SCOPES)
  skewSec: number;
  jwksCooldownSec: number;  // min gap between JWKS refetches for unknown kids (JWKS_COOLDOWN_SEC)
  // When the person is identified by the email claim, must the IdP vouch for it (email_verified)?
  // require: email_verified must be true. if-present: refused only when it says false (ADFS and many
  // older IdPs never send it). off: not checked. Per issuer: "require,https://adfs.example.com=if-present".
  emailVerified?: { default: EmailVerifiedMode; byIssuer: Record<string, EmailVerifiedMode> };
}
export type EmailVerifiedMode = "require" | "if-present" | "off";

/** Parse OIDC_EMAIL_VERIFIED: a default mode and/or issuer=mode pairs, comma-separated. */
export function parseEmailVerified(v: string | undefined): { default: EmailVerifiedMode; byIssuer: Record<string, EmailVerifiedMode> } {
  const modes = new Set(["require", "if-present", "off"]);
  const out = { default: "require" as EmailVerifiedMode, byIssuer: {} as Record<string, EmailVerifiedMode> };
  for (const item of (v ?? "").split(",").map((x) => x.trim()).filter(Boolean)) {
    const i = item.lastIndexOf("=");
    const [iss, mode] = i > 0 ? [item.slice(0, i), item.slice(i + 1)] : [undefined, item];
    if (!modes.has(mode)) throw new Error(`OIDC_EMAIL_VERIFIED: '${mode}' is not require, if-present or off`);
    if (iss) out.byIssuer[iss] = mode as EmailVerifiedMode; else out.default = mode as EmailVerifiedMode;
  }
  return out;
}

export function optionsFromEnv(): VerifierOptions {
  return {
    issuers: csv(process.env.OIDC_ISSUER),
    clients: csv(process.env.OIDC_CLIENT_ID),
    resource: process.env.BROKER_RESOURCE || undefined,
    scopes: csv(process.env.BROKER_REQUIRED_SCOPES),
    skewSec: Number(process.env.TOKEN_SKEW_SEC ?? 30),
    jwksCooldownSec: Number(process.env.JWKS_COOLDOWN_SEC ?? 30),
    emailVerified: parseEmailVerified(process.env.OIDC_EMAIL_VERIFIED),
  };
}

export class TokenVerifier {
  private readonly sets = new Map<string, Promise<JWTVerifyGetKey>>();
  constructor(readonly opts: VerifierOptions, private readonly fetchImpl: typeof fetch = fetch) {}

  /** The issuer's key set, from its discovery document (OIDC, then RFC 8414). */
  private keys(iss: string): Promise<JWTVerifyGetKey> {
    let p = this.sets.get(iss);
    if (!p) {
      p = (async () => {
        let meta: { issuer?: string; jwks_uri?: string } | undefined;
        for (const wk of ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"]) {
          const r = await this.fetchImpl(`${iss.replace(/\/+$/, "")}${wk}`, { signal: AbortSignal.timeout(10_000) }).catch(() => undefined);
          if (r?.ok) { meta = (await r.json()) as typeof meta; break; }
        }
        if (!meta?.jwks_uri) throw new Error(`no discovery document for ${iss}`);
        if (meta.issuer !== iss) throw new Error(`issuer mismatch in discovery (${meta.issuer})`);
        // Unknown kid -> refetch (rotation), but at most once per cooldown; keys cached 10 min.
        return createRemoteJWKSet(new URL(meta.jwks_uri), { cooldownDuration: this.opts.jwksCooldownSec * 1000, cacheMaxAge: 600_000, timeoutDuration: 10_000 });
      })().catch((e) => { this.sets.delete(iss); throw e; });
      this.sets.set(iss, p);
    }
    return p;
  }

  async verify(token: string | undefined, { forMcp = true } = {}): Promise<VerifyResult> {
    if (!token) return { ok: false, error: "invalid_token", reason: "no token" };
    let iss: string | undefined;
    try { iss = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()).iss; } catch { /* below */ }
    if (!iss || !this.opts.issuers.includes(iss)) return { ok: false, error: "invalid_token", reason: "untrusted or missing issuer" };
    let p: JWTPayload;
    try {
      ({ payload: p } = await jwtVerify(token, await this.keys(iss), { issuer: iss, algorithms: ALGS, clockTolerance: this.opts.skewSec, requiredClaims: ["exp"] }));
    } catch (e) {
      const why = e instanceof joseErrors.JOSEError ? e.code : (e as Error).message;
      return { ok: false, error: "invalid_token", reason: why };
    }
    const aud = Array.isArray(p.aud) ? p.aud : p.aud ? [p.aud] : [];
    const { clients, resource, scopes } = this.opts;
    if (clients.length && !clients.includes(String(p.azp)) && !aud.some((a) => clients.includes(a)))
      return { ok: false, error: "invalid_token", reason: "token was issued to another client" };
    if (forMcp && resource && !aud.includes(resource))
      return { ok: false, error: "invalid_token", reason: `audience does not include ${resource}` };
    const granted = typeof p.scope === "string" ? p.scope.split(" ") : Array.isArray(p.scp) ? (p.scp as string[]) : typeof p.scp === "string" ? (p.scp as string).split(" ") : [];
    if (forMcp && scopes.some((s) => !granted.includes(s)))
      return { ok: false, error: "insufficient_scope", reason: `needs scope ${scopes.join(" ")}` };
    const byEmail = keyOf(p.email);
    if (byEmail) {
      const ev = this.opts.emailVerified;
      const mode = ev?.byIssuer[iss] ?? ev?.default ?? "require";
      const said = p.email_verified === true || p.email_verified === "true" ? true : p.email_verified === false || p.email_verified === "false" ? false : undefined;
      if ((mode === "require" && said !== true) || (mode === "if-present" && said === false))
        return { ok: false, error: "invalid_token", reason: said === false ? "the identity provider says this email is not verified" : "the token doesn't say the email is verified (email_verified); for an IdP that never sends it, set OIDC_EMAIL_VERIFIED=if-present for that issuer" };
    }
    const key = byEmail ?? keyOf(p.upn) ?? keyOf(p.preferred_username);
    if (!key) return { ok: false, error: "invalid_token", reason: "no email claim" };
    const act = (p.act as { sub?: string } | undefined)?.sub;
    return { ok: true, who: { key, subject: String(p.sub), via: "oidc", issuer: iss, scopes: granted, agent: act } };
  }

  /** RFC 9728 protected-resource metadata for the MCP endpoint. */
  metadata(resource: string) {
    return {
      resource,
      authorization_servers: this.opts.issuers,
      bearer_methods_supported: ["header"],
      ...(this.opts.scopes.length ? { scopes_supported: this.opts.scopes } : {}),
      resource_name: "mcp-identity-broker",
      resource_signing_alg_values_supported: ALGS,
    };
  }
}

const keyOf = (email: unknown) => (typeof email === "string" && /^[^@\s]+@[^@\s]+$/.test(email) ? email.toLowerCase() : null);

// --- LibreChat session tokens (HS256, shared secret) — relay socket only -----
const LC_SECRET = process.env.JWT_SECRET;
type Jwt = { header: any; payload: any; signingInput: string; sig: Buffer };
function decode(token: string): Jwt | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    return {
      header: JSON.parse(Buffer.from(parts[0], "base64url").toString()),
      payload: JSON.parse(Buffer.from(parts[1], "base64url").toString()),
      signingInput: `${parts[0]}.${parts[1]}`,
      sig: Buffer.from(parts[2], "base64url"),
    };
  } catch {
    return null;
  }
}
const now = () => Math.floor(Date.now() / 1000);
const timeOk = (p: any) => typeof p.exp === "number" && p.exp + 30 >= now() && (typeof p.nbf !== "number" || p.nbf - 30 <= now());

export function verifyLibreChat(token: string | undefined): Identity | null {
  const t = token && decode(token);
  if (!t || !LC_SECRET || t.header.alg !== "HS256") return null;
  const want = createHmac("sha256", LC_SECRET).update(t.signingInput).digest();
  if (t.sig.length !== want.length || !timingSafeEqual(t.sig, want)) return null;
  if (!timeOk(t.payload)) return null;
  const key = keyOf(t.payload.email);
  return key ? { key, subject: String(t.payload.id), via: "librechat" } : null;
}

let shared: TokenVerifier | undefined;
export const verifier = () => (shared ??= new TokenVerifier(optionsFromEnv()));

/** MCP calls: an IdP token, with audience/scope checks. */
export async function verifyOidc(token: string | undefined): Promise<Identity | null> {
  const r = await verifier().verify(token);
  return r.ok ? r.who : null;
}

/** Relay sockets accept either LibreChat's own session token or (OPENID_REUSE_TOKENS) the IdP token. */
export async function verifyRelayToken(token: string | undefined): Promise<string | null> {
  const lc = verifyLibreChat(token);
  if (lc) return lc.key;
  const r = await verifier().verify(token, { forMcp: false });
  return r.ok ? r.who.key : null;
}
