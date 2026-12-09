// Attacks against the broker's caller authentication. Run with the stage-3 stack up.
import { generateKeyPairSync, createSign, createHmac } from "node:crypto";
import WebSocket from "ws";
const BROKER = "https://broker.lab.test";
const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `\n      ${detail}` : ""}`); };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const init = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "attacker", version: "0" } } });
const post = async (headers) => (await fetch(`${BROKER}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers }, body: init })).status;
const exp = Math.floor(Date.now() / 1000) + 600;
const claims = { iss: "https://sso.internal.test:8443/realms/lab", azp: "librechat", sub: "x", email: "alice@lab.test", exp };
const kid = (await (await fetch("https://sso.internal.test:8443/realms/lab/protocol/openid-connect/certs")).json()).keys.find((k) => k.alg === "RS256").kid;
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const rs = (h, p) => { const si = `${b64(h)}.${b64(p)}`; return `${si}.${createSign("RSA-SHA256").update(si).sign(privateKey).toString("base64url")}`; };
const hs = (p, secret) => { const si = `${b64({ alg: "HS256", typ: "JWT" })}.${b64(p)}`; return `${si}.${createHmac("sha256", secret).update(si).digest("base64url")}`; };

check("no credentials at all -> 401", (await post({})) === 401);
check("X-User-Id: alice with no token (the original hole) -> 401", (await post({ "X-User-Id": "alice@lab.test" })) === 401);
check("token signed by attacker's own key, using Keycloak's real kid -> 401", (await post({ authorization: `Bearer ${rs({ alg: "RS256", kid }, claims)}` })) === 401);
check("alg=none token -> 401", (await post({ authorization: `Bearer ${b64({ alg: "none" })}.${b64(claims)}.` })) === 401);
check("HS256 token signed with LibreChat's secret is not accepted on /mcp", (await post({ authorization: `Bearer ${hs({ id: "x", email: "alice@lab.test", exp }, process.env.JWT_SECRET)}` })) === 401);
check("relay: ?userId=alice dev fallback removed (socket refused)", await new Promise((r) => { const ws = new WebSocket(`wss://broker.lab.test/relay?userId=alice@lab.test`); ws.on("close", (c) => r(c === 4401)); ws.on("error", () => r(true)); }));
check("relay: expired LibreChat token refused", await new Promise((r) => { const ws = new WebSocket(`wss://broker.lab.test/relay?token=${hs({ id: "x", email: "alice@lab.test", exp: 1000 }, process.env.JWT_SECRET)}`); ws.on("close", (c) => r(c === 4401)); ws.on("error", () => r(true)); }));
const failed = results.filter((x) => !x.ok); console.log(`\n${results.length - failed.length}/${results.length} passed`);
