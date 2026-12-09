// Stage 6: set up the KMS (HashiCorp Vault, Transit engine) the broker uses: an AES key that wraps
// the broker's vault data key, an ECDSA P-256 key the broker signs client assertions and agent
// actor tokens with (it never leaves Vault), and an AppRole login limited to exactly those operations.
const V = "http://vault.internal.test:8200", H = { "x-vault-token": "lab-root-NOT-SECRET", "content-type": "application/json" };
for (let i = 0; i < 60; i++) { try { if ((await fetch(`${V}/v1/sys/health`)).ok) break; } catch {} await new Promise((r) => setTimeout(r, 1000)); }
const v = async (m, p, b) => { const r = await fetch(`${V}/v1/${p}`, { method: m, headers: H, body: b ? JSON.stringify(b) : undefined }); if (r.status >= 400) throw new Error(`${m} ${p} -> ${r.status} ${await r.text()}`); return r.status === 204 ? null : r.json().catch(() => null); };
await v("POST", "sys/mounts/transit", { type: "transit" }).catch(() => {});
await v("POST", "transit/keys/broker-vault", { type: "aes256-gcm96" });
await v("POST", "transit/keys/broker-signer", { type: "ecdsa-p256" });
await v("PUT", "sys/policies/acl/broker", { policy: `
path "transit/encrypt/broker-vault" { capabilities = ["update"] }
path "transit/decrypt/broker-vault" { capabilities = ["update"] }
path "transit/rewrap/broker-vault" { capabilities = ["update"] }
path "transit/sign/broker-signer" { capabilities = ["update"] }
path "transit/keys/broker-signer" { capabilities = ["read"] }
` });
await v("POST", "sys/auth/approle", { type: "approle" }).catch(() => {});
await v("POST", "auth/approle/role/broker", { token_policies: ["broker"], token_ttl: "1h", secret_id_ttl: "0" });
await v("POST", "auth/approle/role/broker/role-id", { role_id: "broker-role-NOT-SECRET" });
await v("POST", "auth/approle/role/broker/custom-secret-id", { secret_id: "broker-secret-id-NOT-SECRET" });
console.log("vault ready: transit keys broker-vault (AES-GCM), broker-signer (ECDSA P-256); AppRole broker");
