// Stage 6 additions to Keycloak realm "lab" (after setup-kc.mjs):
//  - people whose certificates come from the issuing CA: carol (valid) and dave (revoked)
//  - an optional client scope "mcp-tools" that puts the broker's own resource identifier in the
//    access token's audience (what the broker requires with BROKER_RESOURCE, per the MCP spec)
const KC = "https://sso.internal.test:8443";
const tok = (await (await fetch(`${KC}/realms/master/protocol/openid-connect/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "grant_type=password&client_id=admin-cli&username=admin&password=admin-lab" })).json()).access_token;
const adm = async (m, p, b) => { const r = await fetch(`${KC}/admin/realms/lab${p}`, { method: m, headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: b ? JSON.stringify(b) : undefined }); const t = await r.text(); if (r.status >= 400 && r.status !== 409) throw new Error(`${m} ${p} -> ${r.status} ${t}`); try { return JSON.parse(t); } catch { return t; } };

for (const u of ["carol", "dave"]) {
  await adm("POST", "/users", { username: u, email: `${u}@lab.test`, emailVerified: true, enabled: true, firstName: u, lastName: "Lab",
    credentials: [{ type: "password", value: `${u}-lab-password`, temporary: false }] });
}

const RESOURCE = "https://broker.lab.test/mcp";
await adm("POST", "/client-scopes", { name: "mcp-tools", protocol: "openid-connect", attributes: { "include.in.token.scope": "true", "display.on.consent.screen": "false" },
  protocolMappers: [{ name: "aud-broker", protocol: "openid-connect", protocolMapper: "oidc-audience-mapper", config: { "included.custom.audience": RESOURCE, "access.token.claim": "true", "id.token.claim": "false" } }] });
const scope = (await adm("GET", "/client-scopes")).find((s) => s.name === "mcp-tools");
for (const clientId of ["broker-tests", "librechat"]) {
  const c = (await adm("GET", `/clients?clientId=${clientId}`))[0];
  if (c) await adm("PUT", `/clients/${c.id}/optional-client-scopes/${scope.id}`);
}
console.log("keycloak stage 6 ready: carol, dave, optional scope mcp-tools ->", RESOURCE);
