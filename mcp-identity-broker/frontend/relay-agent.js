/*
 * relay-agent.js — runs inside the LibreChat page (page JS, NOT a browser
 * extension). Serve it from LibreChat and include it once, e.g.:
 *   <script src="/assets/relay-agent.js" defer></script>
 *
 * It holds a WebSocket to the identity broker. When a tool call needs a
 * PKI-gated app, the broker pushes a fetch request here; this runs it in the
 * user's own browser, so the TLS layer presents their Entrust client cert
 * automatically, then posts the response back.
 *
 * It only ever makes GET requests to hosts the broker names, and only reads
 * what the user's own cert is allowed to read.
 */
(function () {
  const BROKER_WS =
    window.__BROKER_WS__ || "wss://broker.internal.example.com/relay";

  // Supply the SAME token/user id LibreChat uses for the broker's X-User-Id.
  // Wire these to however your LibreChat exposes the session (cookie/JWT/context).
  function sessionToken() {
    return window.__LIBRECHAT_TOKEN__ || "";
  }

  let ws;
  let backoff = 1000;

  function connect() {
    const url = `${BROKER_WS}?token=${encodeURIComponent(sessionToken())}`;
    ws = new WebSocket(url);

    ws.onopen = () => {
      backoff = 1000;
    };

    ws.onmessage = async (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type !== "fetch") return;
      reply(msg.id, await runFetch(msg.request));
    };

    ws.onclose = () => {
      setTimeout(connect, backoff);
      backoff = Math.min(backoff * 2, 30000);
    };
    ws.onerror = () => ws.close();
  }

  async function runFetch(request) {
    try {
      // credentials:'include' lets the browser present the client cert and any
      // existing session cookie for that app.
      const res = await fetch(request.url, {
        method: "GET",
        credentials: "include",
        headers: request.headers || {},
      });
      const body = await res.text();
      return {
        status: res.status,
        body,
        contentType: res.headers.get("content-type") || undefined,
      };
    } catch (e) {
      // A thrown fetch here is almost always the app blocking the LibreChat
      // origin (CORS) or being unreachable. Report it so the broker degrades.
      return { error: String((e && e.message) || e) };
    }
  }

  function reply(id, payload) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "result", id, ...payload }));
    }
  }

  connect();
})();
