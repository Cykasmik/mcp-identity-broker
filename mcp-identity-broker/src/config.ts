import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { z } from "zod";

/**
 * apps.yaml schema. Everything app-specific lives here so one generic adapter can
 * serve many badly-behaved systems. Unknown keys are rejected so typos fail loudly
 * at startup instead of silently at 2am.
 */

const FieldPath = z.string(); // "a.b.c", alternatives "x|y", "@attr" for HTML attributes

const Mapping = z
  .object({
    list: FieldPath.optional(),          // JSON/XML path to the result array, or CSS selector for HTML rows
    id: FieldPath.optional(),
    title: FieldPath.optional(),
    url: FieldPath.optional(),
    snippet: FieldPath.optional(),
    content: FieldPath.optional(),       // fetch: path to the main body; "*" = whole document
    contentFormat: z.enum(["text", "html"]).optional(), // treat `content` as HTML and convert to text
    stripHighlights: z.boolean().optional(),            // remove @@@hl@@@ style search highlight markers
  })
  .strict();

const Paging = z
  .object({
    param: z.string().optional(),        // query parameter to increment, e.g. "page" or "start"
    start: z.number().int().default(1),
    step: z.number().int().default(1),   // 1 for page numbers, page size for offsets
    next: FieldPath.optional(),          // or: path to a "next page" link in the response
    maxPages: z.number().int().min(1).max(20).default(3),
  })
  .strict();

/**
 * One step of a multi-step exchange: a login form, an API-key handshake, a SharePoint form digest,
 * an ASP.NET viewstate, an XSRF cookie. `extract` pulls values out of the answer into variables
 * the next steps and the real request can use as {name}:
 *   json:a.b   xml:a.b   css:selector  css:selector@attr   regex:pattern (group 1)   header:name   cookie:name
 * Steps may POST (logins do); they are part of signing in, never part of reading data.
 */
const Step = z
  .object({
    path: z.string(),
    method: z.enum(["GET", "POST"]).default("GET"),
    body: z.string().optional(),
    contentType: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    format: z.enum(["auto", "json", "xml", "html", "text"]).default("auto"),
    extract: z.record(z.string(), z.string()).optional(),
  })
  .strict();

const Endpoint = z
  .object({
    path: z.string(),                    // may contain {query} {id} {cql} {page}
    method: z.enum(["GET", "POST"]).default("GET"),
    // A POST is only allowed when the endpoint is declared read-only (searches over POST, SOAP, GraphQL queries).
    readOnly: z.boolean().optional(),
    body: z.string().optional(),         // template; {query} is JSON-escaped for JSON bodies, XML-escaped for XML
    contentType: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    format: z.enum(["auto", "json", "xml", "html", "text", "pdf"]).default("auto"),
    cqlTemplate: z.string().optional(),  // Confluence: CQL with {query}; exposed to the path as {cql}
    limit: z.number().int().min(1).max(100).optional(),
    response: Mapping.optional(),
    paging: Paging.optional(),
    prelude: z.array(Step).max(5).optional(), // run before every call (per-request digests, viewstate, XSRF)
  })
  .strict()
  .refine((e) => e.method === "GET" || e.readOnly === true, {
    message: "POST endpoints must be declared `readOnly: true` (the broker never writes)",
  });

const Token = z
  .object({
    from: z.string(),                    // request header LibreChat fills with the user's token (customUserVars)
    header: z.string().default("Authorization"),
    prefix: z.string().default("Bearer "),
  })
  .strict();

// ---- OAuth 2.x / OIDC: from a strict OAuth 2.1 server (PAR, DPoP, private_key_jwt, mTLS) down to
// a bare client_secret code flow with no discovery. Everything the server advertises is used;
// everything it doesn't is skipped, so one block works across that whole range.
const OAuth = z
  .object({
    issuer: z.string().url().optional(),         // discovery; or give the endpoints below
    authorizationEndpoint: z.string().url().optional(),
    tokenEndpoint: z.string().url().optional(),
    revocationEndpoint: z.string().url().optional(),
    clientId: z.string(),
    clientAuth: z.enum(["none", "client_secret_basic", "client_secret_post", "private_key_jwt", "tls_client_auth"]).default("client_secret_basic"),
    clientSecretEnv: z.string().optional(),      // env var holding the client secret (never in the file)
    privateKeyFile: z.string().optional(),       // PEM (PKCS#8) for private_key_jwt
    privateKeyKid: z.string().optional(),
    // Or a key spec: "file:/path.pem" or "vault-transit:<key>" (KMS/HSM-held, never in broker memory).
    // Its public key is published at /.well-known/jwks.json for servers that register a jwks_uri.
    signingKey: z.string().optional(),
    // How the person connects: authorization code (+PKCE) in their browser; device code (RFC 8628)
    // when the broker's redirect URI can't be registered; or the legacy password grant, where the
    // person types their password once on a broker page and only the refresh token is kept.
    flow: z.enum(["code", "device", "password"]).default("code"),
    pkce: z.enum(["auto", "S256", "plain", "off"]).default("auto"), // auto: S256 unless the server only offers plain
    // CIBA (OpenID Client-Initiated Backchannel Authentication): push the sign-in to the person's
    // phone instead of a link. "fallback": only when their browser isn't connected.
    ciba: z.enum(["off", "fallback", "prefer"]).default("off"),
    // Where to check who signed in (matchIdentity): the ID token, the userinfo endpoint, or an API
    // URL that returns the account (plain OAuth 2.0 apps with no OpenID Connect).
    identityFrom: z.enum(["auto", "id_token", "userinfo", "url"]).default("auto"),
    identityUrl: z.string().url().optional(),
    identityPath: z.string().default("email|mail|userPrincipalName|upn"),
    // Repair non-conforming token responses (form-encoded, missing token_type, errors with 200).
    lenient: z.boolean().default(true),
    scope: z.string().default("openid offline_access"),
    resource: z.string().optional(),             // RFC 8707 resource indicator
    audience: z.string().optional(),             // non-standard "audience" parameter some servers want
    acr: z.string().optional(),                  // acr_values to ask for up front
    prompt: z.string().optional(),               // e.g. select_account
    extraParams: z.record(z.string(), z.string()).optional(),
    par: z.enum(["auto", "always", "never"]).default("auto"),
    dpop: z.enum(["auto", "always", "never"]).default("auto"),
    // The account that signs in must be the person (email claim of the ID token). Stops someone
    // connecting their own account into another person's broker identity, or the reverse.
    matchIdentity: z.boolean().default(true),
    // Token exchange: get a token for this app from the person's LibreChat sign-in, no prompt at all.
    exchange: z
      .object({
        style: z.enum(["rfc8693", "obo"]).default("rfc8693"), // obo = Entra-style jwt-bearer on_behalf_of
        resource: z.string().optional(),
        audience: z.string().optional(),
        scope: z.string().optional(),
        fallback: z.boolean().default(true),     // if exchange is refused, fall back to the person connecting
        // Send an actor token naming the AI agent (RFC 8693 actor_token): the app then sees
        // "alice, via agent X" (act claim), and can grant the intersection of both.
        actor: z.boolean().default(false),
      })
      .strict()
      .optional(),
    interactive: z.boolean().default(true),      // false: exchange only, never send the person to sign in
  })
  .strict();

// ---- per-person passwords for apps that only know usernames and passwords ----------------------
const Password = z
  .object({
    scheme: z.enum(["auto", "basic", "digest", "steps"]).default("auto"), // auto: whatever the 401 asks for
    fields: z.array(z.enum(["username", "password"])).default(["username", "password"]),
    labels: z.record(z.string(), z.string()).optional(),     // e.g. { password: "API key" }
  })
  .strict();

const Session = z
  .object({
    steps: z.array(Step).min(1).max(6),          // sign-in steps; their cookies and extracted values are reused
    ttlSec: z.number().int().min(10).max(86400).default(900),
    renewOn: z.array(z.number().int()).default([401, 419, 440]), // statuses meaning "session gone" (plus login pages)
  })
  .strict();

const Proxy = z
  .object({
    url: z.string().url(),                       // http://proxy:3128
    usernameEnv: z.string().optional(),
    passwordEnv: z.string().optional(),
  })
  .strict();

const ClientTls = z
  .object({
    certFile: z.string().optional(),             // PEM; may hold the chain (leaf, then intermediates). Re-read when it changes (SPIFFE/cert-manager rotation)
    keyFile: z.string().optional(),
    caFile: z.string().optional(),               // trust only this CA bundle for this app (private PKI)
    // Refuse server certificates revoked in these CRLs (PEM or DER). Every CA in the chain needs
    // one (root and intermediates). URLs are fetched, cached, and refreshed every 15 minutes.
    crlFiles: z.array(z.string()).optional(),
    crlUrls: z.array(z.string().url()).optional(),
  })
  .strict()
  .refine((t) => !!t.certFile === !!t.keyFile, { message: "certFile and keyFile go together" });

// Per-request approval: ask the person before each call, not just once per connector.
const Approval = z
  .object({
    per: z.enum(["connector", "request"]).default("connector"),
    via: z.enum(["browser", "ciba", "browser-then-ciba"]).default("browser-then-ciba"), // ciba: push to their phone
    timeoutSec: z.number().int().min(10).max(110).default(60),
  })
  .strict();

// ---- browser relay: use the token a single-page app keeps for itself ----------------------------
const AppToken = z
  .object({
    openUrl: z.string().url(),                   // the SPA; opened in a background tab to let it sign in
    apiOrigin: z.string().url(),                 // its API: the extension sees the token the SPA sends there
    storage: z
      .object({ area: z.enum(["sessionStorage", "localStorage"]), keyPattern: z.string(), path: z.string().default("secret") })
      .strict()
      .optional(),                               // fallback: read it from web storage (MSAL.js style)
  })
  .strict();

const App = z
  .object({
    title: z.string().optional(),        // human name shown in the consent dialog
    strategy: z.enum(["user-token", "confluence-pat", "pki-relay", "browser", "oauth", "password"]),
    baseUrl: z.string().url(),
    // user-token: where the user's own token comes from and how to send it
    token: Token.optional(),
    patHeader: z.string().optional(),    // legacy confluence-pat shorthand for token.from
    // pki-relay: which browser transport to use
    relay: z.enum(["auto", "page", "extension"]).default("auto"),
    auditHeader: z.boolean().default(true), // send X-Acting-Via; dropped automatically if it trips CORS
    sessionRefresh: z.boolean().default(true), // extension: silently re-run SSO in a background tab once
    loginUrl: z.string().optional(),     // page that triggers the app's SSO (defaults to baseUrl)
    interactive: z.boolean().default(true), // extension: if silent renewal fails, show the sign-in tab to the person
    appToken: AppToken.optional(),       // pki-relay: call the API with the token the app's own SPA holds
    oauth: OAuth.optional(),
    password: Password.optional(),
    session: Session.optional(),
    proxy: Proxy.optional(),             // direct calls go through this forward proxy
    tls: ClientTls.optional(),           // direct calls present this client certificate (workload mTLS)
    approval: Approval.optional(),
    timeoutMs: z.number().int().min(1000).max(120000).default(15000),
    maxBytes: z.number().int().min(1024).max(50_000_000).default(5_000_000),
    maxHits: z.number().int().min(1).max(100).default(20),
    search: Endpoint.optional(),
    fetch: Endpoint,
  })
  .strict();

const Config = z
  .object({
    apps: z.record(z.string(), App),
    relay: z.object({
      timeoutMs: z.number().int().default(20000),
      // Pages allowed to open the relay socket (the LibreChat origin, e.g. https://chat.example.com).
      // Required: a socket from any other origin, or with no Origin, is refused. ["*"] relaxes it.
      // RELAY_ALLOWED_ORIGINS (comma-separated) overrides.
      allowedOrigins: z.array(z.string()).default([]),
      // Relaxation for relay agents older than 2.3, which put the token in the URL (where proxy
      // logs can capture it). Current agents send it as the first message.
      allowQueryToken: z.boolean().default(false),
    }).strict().prefault({}),
    publicUrl: z.string().url().optional(), // where people's browsers reach the broker (OAuth callback, connect pages)
    // AI agents acting through the broker. The agent comes from a header LibreChat sets per MCP
    // server entry (never from the model). Each agent gets its own app allowlist (the call is
    // allowed only if the person AND the agent may use the app), and an actor token naming it.
    agents: z
      .object({
        header: z.string().default("X-Agent-Id"),
        // The agent is proven by a secret key LibreChat sends per MCP server entry (from its own
        // environment, which people never see). The key decides the agent; a call without a valid
        // key acts as `default`, so make that the least-trusted agent.
        keyHeader: z.string().default("X-Agent-Key"),
        // Relaxation for setups that can't send a key: believe the agent name in `header`. Anyone
        // holding a valid token could then claim any agent. Logged at startup.
        trustHeader: z.boolean().default(false),
        default: z.string().default("assistant"),
        issuer: z.string().url().optional(),      // iss of actor tokens (default: publicUrl)
        signingKey: z.string().optional(),        // key spec for actor tokens
        list: z.record(z.string(), z.object({
          title: z.string().optional(),
          apps: z.array(z.string()).default(["*"]),
          keyEnv: z.string().optional(),          // env var holding this agent's key (never the key itself)
        }).strict())
          .default({ assistant: { apps: ["*"] } }),
      })
      .strict()
      .optional(),
    // Per-request approvals pushed to the person's phone (CIBA) use this OAuth app's client.
    approver: z.object({ app: z.string(), loginHint: z.enum(["email", "sub"]).default("email") }).strict().optional(),
    consent: z
      .object({
        required: z.boolean().default(true),
        days: z.number().int().min(1).max(365).default(30),
        store: z.string().default("data/grants.json"),
      })
      .strict()
      .prefault({}),
  })
  .strict();

export type AppConfig = z.infer<typeof App> & { name: string };
export type EndpointConfig = z.infer<typeof Endpoint>;
export type MappingConfig = z.infer<typeof Mapping>;
export type StepConfig = z.infer<typeof Step>;
export type OAuthConfig = z.infer<typeof OAuth>;
export type AgentsConfig = NonNullable<z.infer<typeof Config>["agents"]>;
export type BrokerConfig = Omit<z.infer<typeof Config>, "apps"> & { apps: Record<string, AppConfig> };

export function loadConfig(path = "apps.yaml"): BrokerConfig {
  const raw = parse(readFileSync(path, "utf8"));
  const res = Config.safeParse(raw);
  if (!res.success) {
    const lines = res.error.issues.map((i) => `  ${i.path.join(".")}: ${i.message}`);
    throw new Error(`${path} is invalid:\n${lines.join("\n")}`);
  }
  const apps: Record<string, AppConfig> = {};
  for (const [name, a] of Object.entries(res.data.apps)) {
    const app = { ...a, name } as AppConfig;
    if (app.strategy === "confluence-pat") {
      app.strategy = "user-token";
      app.token ??= { from: app.patHeader ?? "X-Confluence-PAT", header: "Authorization", prefix: "Bearer " };
    }
    if (app.strategy === "browser") app.strategy = "pki-relay";
    if (app.strategy === "user-token" && !app.token) throw new Error(`${path}: app '${name}' uses user-token but has no token: { from: <header> }`);
    if (app.strategy === "oauth" && !app.oauth) throw new Error(`${path}: app '${name}' uses oauth but has no oauth: block`);
    if (app.strategy === "oauth" && !app.oauth!.issuer && !(app.oauth!.tokenEndpoint && (app.oauth!.authorizationEndpoint || app.oauth!.flow !== "code")))
      throw new Error(`${path}: app '${name}': oauth needs an issuer (discovery) or tokenEndpoint (+ authorizationEndpoint for the code flow)`);
    if (app.strategy === "password") app.password ??= { scheme: app.session ? "steps" : "auto", fields: ["username", "password"] };
    if (app.oauth && app.oauth.privateKeyFile && !app.oauth.signingKey) app.oauth.signingKey = `file:${app.oauth.privateKeyFile}`;
    if (app.oauth?.clientAuth === "private_key_jwt" && !app.oauth.signingKey) throw new Error(`${path}: app '${name}': private_key_jwt needs signingKey (or privateKeyFile)`);
    if (app.oauth?.flow === "password" && app.oauth.exchange) throw new Error(`${path}: app '${name}': the password flow and token exchange don't mix`);
    if (app.appToken && app.strategy !== "pki-relay") throw new Error(`${path}: app '${name}': appToken only works with the browser relay`);
    app.baseUrl = app.baseUrl.replace(/\/+$/, "");
    apps[name] = app;
  }
  const ag = res.data.agents;
  if (ag && !ag.list[ag.default]) throw new Error(`${path}: agents.default '${ag.default}' is not in agents.list`);
  if (res.data.approver && apps[res.data.approver.app]?.strategy !== "oauth") throw new Error(`${path}: approver.app must name an oauth app`);
  return { ...res.data, apps };
}

export const isRelay = (a: AppConfig) => a.strategy === "pki-relay";
