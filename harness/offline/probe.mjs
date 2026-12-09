// Runs inside the broker container (no network): touches every endpoint that needs no IdP.
const B = "http://127.0.0.1:8080";
const out = {};
const get = async (p) => { const r = await fetch(B + p); return [r.status, (await r.text()).length]; };
out.healthz = await get("/healthz");
out.readyz = await get("/readyz");
out.prm = await get("/.well-known/oauth-protected-resource/mcp");
out.jwks = await get("/.well-known/jwks.json");
out.agent = await get("/agent/relay-agent.js");
// A JWT from the configured issuer: the broker may contact that issuer (allowed), nothing else.
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = `${b64({ alg: "RS256", kid: "x" })}.${b64({ iss: process.env.OIDC_ISSUER, exp: 9999999999, email: "a@b.test" })}.c2ln`;
const r = await fetch(B + "/mcp", { method: "POST", headers: { authorization: `Bearer ${jwt}`, "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
out.mcp = [r.status, r.headers.get("www-authenticate")?.includes("resource_metadata") ?? false];
// Relay socket from a page that isn't LibreChat: refused.
out.relayBadOrigin = await new Promise((res) => {
  const ws = new WebSocket("ws://127.0.0.1:8080/relay", { headers: { origin: "https://evil.test" } });
  ws.onopen = () => res("open"); ws.onerror = () => res("refused"); ws.onclose = () => res("refused");
}).catch(() => "refused");
console.log(JSON.stringify(out));
