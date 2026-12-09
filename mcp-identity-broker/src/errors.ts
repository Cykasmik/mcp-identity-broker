/**
 * Every way a legacy app can fail, with a message a person (and the model) can act on.
 * The rule: never say "error 500" when we can say what to do.
 */
export type ErrorKind =
  | "consent_required"   // person hasn't approved this connector
  | "no_token"           // user-token app, token not set in LibreChat
  | "token_rejected"     // 401/403 with the person's token
  | "offline"            // no relay socket for this person
  | "extension_missing"  // app needs the extension, it isn't active
  | "cors"               // app won't let the LibreChat page read it
  | "unreachable"        // network / TLS / certificate not presented
  | "mixed_content"      // http:// app, https:// page
  | "login_required"     // SSO / login page / expired session
  | "connect_required"   // OAuth / password app the person hasn't connected yet (or the grant ended)
  | "step_up_required"   // app wants a stronger sign-in (MFA, passkey) than the person's token carries
  | "interaction_required" // sign-in needs the person (MFA prompt, account picker) and they didn't finish it
  | "cert_renegotiation" // cert requested mid-connection (IIS per-folder), fails on TLS 1.3
  | "windows_login"      // Kerberos/NTLM challenge the browser couldn't answer
  | "denied"             // 403 as the person: not entitled
  | "not_found"
  | "rate_limited"
  | "timeout"
  | "too_large"
  | "unsupported"        // websocket-only, IE-mode, unreadable format
  | "http"               // other HTTP status
  | "config";

export class BrokerError extends Error {
  constructor(
    readonly kind: ErrorKind,
    message: string,
    readonly app?: string,
    readonly detail?: Record<string, unknown>,
  ) {
    super(message);
  }
}

export const describeError = (e: unknown): string =>
  e instanceof BrokerError ? e.message : e instanceof Error ? e.message : String(e);

/** Turn an HTTP status (+ what we can see of the response) into a classified error. */
export function httpError(app: string, title: string, status: number, headers: Record<string, string>, bodyText: string): BrokerError {
  const www = headers["www-authenticate"] ?? "";
  const body = bodyText.slice(0, 4000);
  if (status === 401 && /negotiate|ntlm/i.test(www))
    return new BrokerError("windows_login", `${title} needs Windows login (${www.split(/[ ,]/)[0]}) and your browser didn't complete it. Its address must be in the browser's integrated-authentication allowlist (a desktop policy).`, app);
  if ((status === 401 || status === 403) && /certificate (has been )?revoked|revoked certificate|certificate revoked/i.test(body))
    return new BrokerError("denied", `${title} refused your certificate because it has been revoked. You'll need a new certificate (or smartcard) from whoever issues them.`, app);
  if ((status === 401 || status === 403) && /certificate not trusted|unknown ca|unable to verify/i.test(body))
    return new BrokerError("denied", `${title} doesn't trust the issuer of your certificate. The app owner needs to add your certificate authority (and its issuing CA) to the app's trust list.`, app);
  if ((status === 403 || status === 401) && /client certificate|403\.7|ssl certificate|certificate required/i.test(body))
    return new BrokerError("cert_renegotiation", `${title} asked for your certificate after the connection was set up. Browsers can't do that on TLS 1.3. The app owner needs to require certificates at the start of the connection (or the server must stay on TLS 1.2).`, app);
  if (status === 401 || status === 403)
    return new BrokerError("denied", `${title} refused the request as you (${status}). You may not have access to this item.`, app);
  if (status === 404) return new BrokerError("not_found", `${title} has no such item (404).`, app);
  if (status === 429 || status === 503) {
    const ra = headers["retry-after"];
    return new BrokerError("rate_limited", `${title} is busy or rate-limiting (${status})${ra ? `; it asked to wait ${ra}s` : ""}. Try again shortly.`, app, { retryAfter: ra });
  }
  return new BrokerError("http", `${title} returned an error (${status}).`, app);
}
