import { randomUUID } from "node:crypto";
import type { Server } from "node:http";
import { WebSocketServer, type WebSocket } from "ws";

/**
 * The relay hub borrows the person's own browser. MCP tool calls run server-side, so for apps
 * that only trust the person's browser (client certificate, SSO session, Windows login) the
 * broker parks the call and pushes it down a WebSocket to that person's LibreChat tab, which
 * makes the request itself (directly, or through the broker extension when installed).
 *
 * Every socket is bound to the identity its token proves, so a call can only ever be sent to
 * the browser of the person who made it.
 */

export interface RelayRequest {
  url: string;
  method: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  via: "auto" | "page" | "extension";
  auditHeader?: string;      // header name to add; the agent drops it automatically if it trips CORS
  sessionRefresh?: boolean;  // extension: re-run SSO in a background tab once on login_required
  loginUrl?: string;
  maxBytes: number;
  timeoutMs: number;
  interactive?: boolean;     // extension: if silent renewal fails, show the sign-in tab and wait for the person
  readCookies?: string[];    // extension: return these cookies (XSRF tokens) with the response
  appToken?: { openUrl: string; apiOrigin: string; storage?: { area: string; keyPattern: string; path: string } };
}

/** How long the person gets to finish an interactive sign-in the extension shows them. */
export const INTERACTIVE_MS = 45_000; // then the tab stays open and the call reports interaction_required

export interface RelayResponse {
  status: number;
  headers: Record<string, string>;
  text?: string;
  base64?: string;
  bytes: number;
  finalUrl?: string;
  truncated?: boolean;
  via: "page" | "extension";
  auditHeaderDropped?: boolean;
  sessionRefreshed?: boolean;
  interacted?: boolean;
  cookies?: Record<string, string>;
}

export type RelayErrorKind =
  | "offline" | "timeout" | "cors" | "unreachable" | "mixed_content" | "login_required"
  | "extension_missing" | "too_large" | "blocked_host" | "network" | "interaction_required";

export class RelayError extends Error {
  constructor(message: string, readonly kind: RelayErrorKind, readonly detail?: Record<string, unknown>) {
    super(message);
  }
}

export interface ConsentApp { name: string; title: string; baseUrl: string; access: string }
export interface ConsentHandlers {
  decide(user: string, app: string, allow: boolean, days?: number): void;
  revoke(user: string, app: string): void;
  state(user: string): unknown;
}

interface Peer { ws: WebSocket; extension: null | { version: string; hosts: string[] } }
export interface ApprovalAsk { code: string; action: string; agent?: string; apps: { name: string; title: string }[] }
interface Asking { user: string; apps: Set<string>; resolve: (d: Record<string, boolean>) => void; timer: NodeJS.Timeout }
interface Pending { resolve: (r: RelayResponse) => void; reject: (e: RelayError) => void; timer: NodeJS.Timeout; user: string }

type VerifyUser = (token: string | undefined) => Promise<string | null> | string | null;

export class RelayHub {
  private readonly peers = new Map<string, Set<Peer>>();
  private readonly pending = new Map<string, Pending>();
  private readonly asking = new Map<string, Asking>();
  private consent?: ConsentHandlers;

  constructor(private readonly timeoutMs: number) {}

  attach(server: Server, path: string, verify: VerifyUser, consent: ConsentHandlers): void {
    this.consent = consent;
    const wss = new WebSocketServer({ server, path, maxPayload: 60 * 1024 * 1024 });
    wss.on("connection", async (ws, req) => {
      // Buffer anything the page sends while the token is being verified.
      const early: string[] = [];
      const buffer = (raw: unknown) => early.push(String(raw));
      ws.on("message", buffer);
      const token = new URL(req.url ?? "", "http://x").searchParams.get("token") ?? undefined;
      let user: string | null = null;
      try { user = await verify(token); } catch { user = null; }
      if (!user) { ws.close(4401, "unauthorized"); return; }
      ws.off("message", buffer);
      const peer: Peer = { ws, extension: null };
      let set = this.peers.get(user);
      if (!set) this.peers.set(user, (set = new Set()));
      set.add(peer);
      const onMsg = (raw: unknown) => this.onMessage(user!, peer, String(raw));
      ws.on("message", onMsg);
      ws.on("close", () => set!.delete(peer));
      ws.on("error", () => set!.delete(peer));
      for (const m of early) onMsg(m);
      ws.send(JSON.stringify({ type: "welcome", user }));
    });
  }

  private onMessage(user: string, peer: Peer, raw: string): void {
    let msg: any;
    try { msg = JSON.parse(raw); } catch { return; }
    switch (msg?.type) {
      case "hello":
        peer.extension = msg.extension && typeof msg.extension === "object"
          ? { version: String(msg.extension.version ?? "?"), hosts: Array.isArray(msg.extension.hosts) ? msg.extension.hosts.map(String) : [] }
          : null;
        return;
      case "result": {
        const p = this.pending.get(msg.id);
        if (!p || p.user !== user) return; // a result can only answer a call sent to this person
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new RelayError(String(msg.error.message ?? msg.error), (msg.error.kind ?? "network") as RelayErrorKind, msg.error.detail));
        else p.resolve({
          status: Number(msg.status) || 0, headers: lower(msg.headers), text: msg.text, base64: msg.base64,
          bytes: Number(msg.bytes) || 0, finalUrl: msg.finalUrl, truncated: !!msg.truncated,
          via: msg.via === "extension" ? "extension" : "page", auditHeaderDropped: !!msg.auditHeaderDropped,
          sessionRefreshed: !!msg.sessionRefreshed, interacted: !!msg.interacted,
          cookies: msg.cookies && typeof msg.cookies === "object" ? Object.fromEntries(Object.entries(msg.cookies).map(([k, v]) => [k, String(v)])) : undefined,
        });
        return;
      }
      // Consent decisions can ONLY arrive here: from the person's own authenticated browser,
      // never from the model or a tool call.
      case "consent":
        this.consent?.decide(user, String(msg.app), msg.decision === "allow", Number(msg.days) || undefined);
        peer.ws.send(JSON.stringify({ type: "consent-state", apps: this.consent?.state(user) }));
        return;
      case "consent-revoke":
        this.consent?.revoke(user, String(msg.app));
        peer.ws.send(JSON.stringify({ type: "consent-state", apps: this.consent?.state(user) }));
        return;
      // Per-request approvals, like consent, only ever come from the person's own browser.
      case "approve-decision": {
        const a = this.asking.get(String(msg.id));
        if (!a || a.user !== user) return;
        const d: Record<string, boolean> = {};
        for (const n of a.apps) d[n] = msg.apps?.[n] === true;
        this.finishAsk(String(msg.id), d);
        return;
      }
      case "consent-list":
        peer.ws.send(JSON.stringify({ type: "consent-state", apps: this.consent?.state(user) }));
        return;
    }
  }

  private live(user: string): Peer[] {
    return [...(this.peers.get(user) ?? [])].filter((p) => p.ws.readyState === p.ws.OPEN).reverse();
  }
  isOnline(user: string): boolean { return this.live(user).length > 0; }
  hasExtension(user: string): boolean { return this.live(user).some((p) => p.extension); }

  /** Push a notice (connect link, connection state) to the person's open tab(s). */
  notify(user: string, msg: Record<string, unknown>): boolean {
    const peers = this.live(user);
    for (const p of peers) p.ws.send(JSON.stringify(msg));
    return peers.length > 0;
  }

  /** Ask the person's open tab(s) to show the consent dialog. Returns false if no tab is open. */
  requestConsent(user: string, apps: ConsentApp[]): boolean {
    const peers = this.live(user);
    for (const p of peers) p.ws.send(JSON.stringify({ type: "consent-request", apps }));
    return peers.length > 0;
  }

  /** Ask the person (in their open tab) to approve one request. Resolves with each app's answer; missing = no answer. */
  askApproval(user: string, ask: ApprovalAsk, timeoutMs: number): Promise<Record<string, boolean>> {
    const id = randomUUID();
    return new Promise((resolve) => {
      const timer = setTimeout(() => this.finishAsk(id, {}), timeoutMs);
      this.asking.set(id, { user, apps: new Set(ask.apps.map((a) => a.name)), resolve, timer });
      if (!this.notify(user, { type: "approve-request", id, ...ask })) this.finishAsk(id, {});
    });
  }
  private finishAsk(id: string, d: Record<string, boolean>) {
    const a = this.asking.get(id);
    if (!a) return;
    this.asking.delete(id);
    clearTimeout(a.timer);
    this.notify(a.user, { type: "approve-done", id }); // close the prompt in every tab
    a.resolve(d);
  }

  dispatch(user: string, request: RelayRequest): Promise<RelayResponse> {
    const peers = this.live(user);
    if (!peers.length)
      return Promise.reject(new RelayError("Your browser isn't connected to the broker. Open or refresh LibreChat, then ask again.", "offline"));
    let peer = peers[0];
    if (request.via === "extension") {
      const withExt = peers.find((p) => p.extension);
      if (!withExt) return Promise.reject(new RelayError("This app needs the broker browser extension, which isn't installed or active in your browser.", "extension_missing"));
      peer = withExt;
    } else if (request.via === "auto") {
      peer = peers.find((p) => p.extension) ?? peers[0];
    }
    const id = randomUUID();
    const promise = new Promise<RelayResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new RelayError("Your browser didn't answer in time (the app may be slow, or a certificate/PIN prompt is waiting).", "timeout"));
      }, Math.max(request.timeoutMs + 5000, this.timeoutMs) + (request.interactive || request.appToken ? INTERACTIVE_MS + 20_000 : 0));
      this.pending.set(id, { resolve, reject, timer, user });
    });
    peer.ws.send(JSON.stringify({ type: "fetch", id, request }));
    return promise;
  }
}

function lower(h: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (h && typeof h === "object") for (const [k, v] of Object.entries(h)) out[k.toLowerCase()] = String(v);
  return out;
}
