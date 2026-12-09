import { randomUUID } from "node:crypto";
import type { Server } from "node:http";
import { WebSocketServer, type WebSocket } from "ws";

/**
 * The relay hub lets the broker borrow the user's browser.
 *
 * LibreChat runs MCP tool calls server-side, so the browser is not in the loop
 * by default. For apps that authenticate with the user's Entrust browser cert,
 * the broker cannot present that cert itself. So it PARKS the call and pushes
 * it down a WebSocket to the user's own LibreChat tab, which does the fetch()
 * with credentials:'include' — their cert is presented by the TLS layer — and
 * posts the response back. The user's machine makes the call, exactly as when
 * they browse the app directly.
 *
 * CORS caveat: for the page's JS to READ the response, the app must allow the
 * LibreChat origin. If it does not, the browser reports a network error, which
 * surfaces here as a RelayError so the caller can degrade gracefully.
 */

export interface RelayRequest {
  url: string;
  method: "GET";
  headers?: Record<string, string>;
}

export interface RelayResponse {
  status: number;
  body: string;
  contentType?: string;
}

export class RelayError extends Error {
  constructor(
    message: string,
    readonly kind: "offline" | "timeout" | "cors" | "http",
  ) {
    super(message);
  }
}

interface Pending {
  resolve: (r: RelayResponse) => void;
  reject: (e: RelayError) => void;
  timer: NodeJS.Timeout;
}

export class RelayHub {
  // userId -> live sockets (a user may have several tabs open)
  private readonly sockets = new Map<string, Set<WebSocket>>();
  private readonly pending = new Map<string, Pending>();

  constructor(private readonly timeoutMs: number) {}

  /** Attach a /relay WebSocket endpoint to an existing HTTP server. */
  attach(server: Server, path = "/relay", verify?: VerifyUser): void {
    const wss = new WebSocketServer({ server, path });
    wss.on("connection", async (ws, req) => {
      const userId = await resolveUser(req, verify);
      if (!userId) {
        ws.close(4401, "unauthorized");
        return;
      }
      this.register(userId, ws);
    });
  }

  private register(userId: string, ws: WebSocket): void {
    let set = this.sockets.get(userId);
    if (!set) this.sockets.set(userId, (set = new Set()));
    set.add(ws);

    ws.on("message", (raw) => this.onMessage(raw.toString()));
    ws.on("close", () => set!.delete(ws));
    ws.on("error", () => set!.delete(ws));
  }

  private onMessage(raw: string): void {
    let msg: BrowserMessage;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (msg.type !== "result") return;
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    clearTimeout(p.timer);

    if (msg.error) {
      // fetch() throwing in the browser is almost always a CORS/network block.
      p.reject(new RelayError(msg.error, "cors"));
    } else {
      p.resolve({
        status: msg.status ?? 0,
        body: msg.body ?? "",
        contentType: msg.contentType,
      });
    }
  }

  /** Park a call and push it to one of the user's live tabs. */
  dispatch(userId: string, request: RelayRequest): Promise<RelayResponse> {
    const set = this.sockets.get(userId);
    const ws = set && [...set].reverse().find((s) => s.readyState === s.OPEN);
    if (!ws) {
      return Promise.reject(
        new RelayError(
          "Your browser is not connected to the relay. Open or refresh LibreChat.",
          "offline",
        ),
      );
    }

    const id = randomUUID();
    const promise = new Promise<RelayResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new RelayError("Relay timed out waiting for the browser.", "timeout"));
      }, this.timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
    });

    ws.send(JSON.stringify({ type: "fetch", id, request } satisfies ServerMessage));
    return promise;
  }

  isOnline(userId: string): boolean {
    const set = this.sockets.get(userId);
    return !!set && [...set].some((s) => s.readyState === s.OPEN);
  }
}

type VerifyUser = (token: string | undefined) => Promise<string | null> | string | null;

async function resolveUser(
  req: { url?: string; headers: Record<string, unknown> },
  verify?: VerifyUser,
): Promise<string | null> {
  const url = new URL(req.url ?? "", "http://x");
  const token = url.searchParams.get("token") ?? undefined;
  // WIRE THIS to your LibreChat session: verify the JWT and return its user id.
  // The default trusts a ?userId=... param and is for local dev ONLY.
  if (verify) return verify(token);
  return url.searchParams.get("userId");
}

type ServerMessage = { type: "fetch"; id: string; request: RelayRequest };
type BrowserMessage = {
  type: "result";
  id: string;
  status?: number;
  body?: string;
  contentType?: string;
  error?: string;
};
