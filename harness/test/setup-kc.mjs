// Configure Keycloak realm "lab" so the browser flow is: existing SSO cookie OR X.509 client certificate (CN -> username).
const KC = "https://sso.internal.test:8443";
for (let i = 0; i < 90; i++) { try { if ((await fetch(`${KC}/realms/lab/.well-known/openid-configuration`)).ok) break; } catch {} await new Promise((r) => setTimeout(r, 2000)); }
const tok = (await (await fetch(`${KC}/realms/master/protocol/openid-connect/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "grant_type=password&client_id=admin-cli&username=admin&password=admin-lab" })).json()).access_token;
const adm = async (m, p, b) => { const r = await fetch(`${KC}/admin/realms/lab${p}`, { method: m, headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: b ? JSON.stringify(b) : undefined }); const t = await r.text(); if (r.status >= 400 && r.status !== 409) throw new Error(`${m} ${p} -> ${r.status} ${t}`); try { return JSON.parse(t); } catch { return t; } };
const F = "x509-browser";
await adm("POST", "/authentication/flows", { alias: F, providerId: "basic-flow", topLevel: true, builtIn: false, description: "cookie or X.509" });
let ex = await adm("GET", `/authentication/flows/${F}/executions`);
for (const provider of ["auth-cookie", "auth-x509-client-username-form"]) if (!ex.some((e) => e.providerId === provider)) await adm("POST", `/authentication/flows/${F}/executions/execution`, { provider });
ex = await adm("GET", `/authentication/flows/${F}/executions`);
for (const e of ex) await adm("PUT", `/authentication/flows/${F}/executions`, { ...e, requirement: "ALTERNATIVE" });
const x = ex.find((e) => e.providerId === "auth-x509-client-username-form");
if (!x.authenticationConfig) await adm("POST", `/authentication/executions/${x.id}/config`, { alias: "x509-cn", config: {
  "x509-cert-auth.mapping-source-selection": "Subject's Common Name", "x509-cert-auth.mapper-selection": "Username or Email",
  "x509-cert-auth.regular-expression": "(.*?)(?:$)", "x509-cert-auth.canonical-dn-enabled": "false",
  "x509-cert-auth.confirmation-page-disallowed": "true", "x509-cert-auth.crl-checking-enabled": "false", "x509-cert-auth.ocsp-checking-enabled": "false" } });
await adm("PUT", "", { realm: "lab", browserFlow: F });
// Test-only: a direct-grant client and passwords so tests can mint real access tokens without a browser.
await adm("POST", "/clients", { clientId: "broker-tests", publicClient: true, directAccessGrantsEnabled: true, standardFlowEnabled: false });
for (const u of await adm("GET", "/users")) {
  await adm("PUT", `/users/${u.id}`, { ...u, emailVerified: true, firstName: u.firstName || u.username, lastName: u.lastName || "Lab", requiredActions: [] });
  await adm("PUT", `/users/${u.id}/reset-password`, { type: "password", value: `${u.username}-lab-password`, temporary: false });
}
// Stage 5: Keycloak standard token exchange (RFC 8693). The broker (client broker-te) exchanges
// the person's token for one with audience kc-records-api. Subject tokens must name broker-te
// in their audience, and broker-te must be able to hold the kc-records-api audience.
const findClient = async (id) => (await adm("GET", `/clients?clientId=${id}`))[0];
await adm("POST", "/clients", { clientId: "kc-records-api", publicClient: false, bearerOnly: true, standardFlowEnabled: false });
await adm("POST", "/clients", { clientId: "broker-te", publicClient: false, secret: "broker-te-secret-NOT-REAL", standardFlowEnabled: false,
  directAccessGrantsEnabled: false, serviceAccountsEnabled: false, attributes: { "standard.token.exchange.enabled": "true" } });
const aud = (target) => ({ name: `aud-${target}`, protocol: "openid-connect", protocolMapper: "oidc-audience-mapper",
  config: { "included.client.audience": target, "access.token.claim": "true", "id.token.claim": "false" } });
for (const [client, target] of [["broker-te", "kc-records-api"], ["broker-tests", "broker-te"], ["librechat", "broker-te"]]) {
  const c = await findClient(client);
  if (c && !(c.protocolMappers ?? []).some((m) => m.name === `aud-${target}`)) await adm("POST", `/clients/${c.id}/protocol-mappers/models`, aud(target));
}
console.log("keycloak ready; browserFlow =", (await adm("GET", "")).browserFlow);
