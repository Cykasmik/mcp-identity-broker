// Builds the broker browser extension for one deployment from apps.yaml.
//   node extension/build.mjs --apps apps.yaml --librechat https://chat.example.com [--out extension/dist] [--version 1.0.0]
// Host permissions are exactly the browser-relay apps' origins, so the extension can't be
// used to reach anything else. Re-run (and bump --version) when apps.yaml changes.
import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../dist/config.js";

const here = dirname(fileURLToPath(import.meta.url));
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const appsFile = arg("apps", "apps.yaml");
const librechat = (arg("librechat", "") || "").split(",").map((s) => s.trim()).filter(Boolean).map((s) => new URL(s).origin);
const out = arg("out", join(here, "dist"));
const version = arg("version", "1.0.0");
if (!librechat.length) { console.error("--librechat <origin>[,<origin>] is required"); process.exit(2); }

const cfg = loadConfig(appsFile);
const relayApps = Object.values(cfg.apps).filter((a) => a.strategy === "pki-relay");
const byOrigin = new Map();
for (const a of relayApps) {
  const origin = new URL(a.baseUrl).origin;
  const prefix = new URL(a.baseUrl).pathname.replace(/\/$/, "");
  const e = byOrigin.get(origin) ?? { origin, post: [] };
  for (const ep of [a.search, a.fetch]) if (ep?.method === "POST" && ep.readOnly) e.post.push(prefix + ep.path.split(/[?{]/)[0]);
  byOrigin.set(origin, e);
}
const apps = [...byOrigin.values()];

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
cpSync(join(here, "src"), out, { recursive: true });
writeFileSync(join(out, "config.json"), JSON.stringify({ librechat, apps }, null, 2));
writeFileSync(join(out, "manifest.json"), JSON.stringify({
  manifest_version: 3,
  name: "MCP Identity Broker",
  version,
  description: "Lets the assistant in LibreChat read your work systems as you, through your browser.",
  background: { service_worker: "background.js" },
  content_scripts: [{ matches: librechat.map((o) => `${o}/*`), js: ["content.js"], run_at: "document_start" }],
  host_permissions: apps.map((a) => `${a.origin}/*`),
  minimum_chrome_version: "116",
}, null, 2));
console.log(`extension written to ${out}: ${apps.length} app origin(s), LibreChat ${librechat.join(", ")}`);
