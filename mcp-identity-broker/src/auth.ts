import { createHmac, createPublicKey, timingSafeEqual, verify as rsaVerify } from "node:crypto";

/**
 * Caller identity. The broker never trusts a client-supplied user id: every MCP
 * call and every relay socket must carry a token the broker verifies itself.
 * Both sides resolve to the same canonical key (lower-cased email), so a tool
 * call can only ever be relayed to the browser of the person who made it.
 */
export interface Identity {
  key: string;      // canonical user key used to pair MCP calls with relay sockets
  subject: string;  // token subject, for audit
  via: "oidc" | "librechat";
}

const ISSUER = process.env.OIDC_ISSUER;             // e.g. https://sso.example/realms/lab
// LibreChat's client id(s), checked as azp/aud. Comma-separated, for estates with several front ends.
const CLIENTS = (process.env.OIDC_CLIENT_ID ?? "").split(",").map((s) => s.trim()).filter(Boolean);
const LC_SECRET = process.env.JWT_SECRET;           // LibreChat's session-token secret (relay only)
const SKEW = 30;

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
const timeOk = (p: any) =>
  typeof p.exp === "number" && p.exp + SKEW >= now() && (typeof p.nbf !== "number" || p.nbf - SKEW <= now());
const keyOf = (email: unknown) => (typeof email === "string" && email.includes("@") ? email.toLowerCase() : null);

// --- OIDC access tokens (RS256, issuer JWKS) --------------------------------
let jwks: { at: number; keys: any[] } | null = null;
async function jwk(kid: string): Promise<any | null> {
  if (!ISSUER) return null;
  const fresh = jwks && Date.now() - jwks.at < 10 * 60_000;
  let k = fresh ? jwks!.keys.find((x) => x.kid === kid) : undefined;
  if (!k) {
    const meta = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json();
    if (meta.issuer !== ISSUER) throw new Error("issuer mismatch in discovery");
    jwks = { at: Date.now(), keys: (await (await fetch(meta.jwks_uri)).json()).keys ?? [] };
    k = jwks.keys.find((x) => x.kid === kid);
  }
  return k ?? null;
}

export async function verifyOidc(token: string | undefined): Promise<Identity | null> {
  const t = token && decode(token);
  if (!t || t.header.alg !== "RS256" || typeof t.header.kid !== "string") return null;
  const p = t.payload;
  if (p.iss !== ISSUER || !timeOk(p)) return null;
  const aud = Array.isArray(p.aud) ? p.aud : [p.aud];
  if (CLIENTS.length && !CLIENTS.includes(p.azp) && !aud.some((a: unknown) => CLIENTS.includes(String(a)))) return null;
  const k = await jwk(t.header.kid).catch(() => null);
  if (!k || k.kty !== "RSA") return null;
  if (!rsaVerify("RSA-SHA256", Buffer.from(t.signingInput), createPublicKey({ key: k, format: "jwk" }), t.sig)) return null;
  const key = keyOf(p.email);
  return key ? { key, subject: String(p.sub), via: "oidc" } : null;
}

// --- LibreChat session tokens (HS256, shared secret) — relay socket only -----
export function verifyLibreChat(token: string | undefined): Identity | null {
  const t = token && decode(token);
  if (!t || !LC_SECRET || t.header.alg !== "HS256") return null;
  const want = createHmac("sha256", LC_SECRET).update(t.signingInput).digest();
  if (t.sig.length !== want.length || !timingSafeEqual(t.sig, want)) return null;
  if (!timeOk(t.payload)) return null;
  const key = keyOf(t.payload.email);
  return key ? { key, subject: String(t.payload.id), via: "librechat" } : null;
}

/** Relay sockets accept either: LibreChat's own session token, or (OPENID_REUSE_TOKENS) the IdP token. */
export async function verifyRelayToken(token: string | undefined): Promise<string | null> {
  return (verifyLibreChat(token) ?? (await verifyOidc(token)))?.key ?? null;
}
