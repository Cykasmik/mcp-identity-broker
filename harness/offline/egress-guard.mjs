// Preloaded into the broker (NODE_OPTIONS=--import) by the offline smoke test. Records every attempt
// to open a connection or resolve a name that isn't one of ALLOWED_HOSTS (the hosts the config names).
// The broker must never call out anywhere else: no CDNs, update checks or telemetry by default.
import net from "node:net";
import tls from "node:tls";
import dns from "node:dns";

const allowed = new Set((process.env.ALLOWED_HOSTS ?? "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean));
const local = (h) => !h || h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "0.0.0.0" || h === "::";
const check = (host, how) => {
  const h = String(host ?? "").toLowerCase();
  if (!local(h) && !allowed.has(h)) process.stderr.write(`EGRESS-ATTEMPT ${how} ${h}\n`);
};
const hostOf = (a) => (typeof a[0] === "object" && a[0] !== null ? a[0].host ?? a[0].servername : typeof a[0] === "number" ? a[1] : undefined);
for (const [mod, name] of [[net, "connect"], [net, "createConnection"], [tls, "connect"]]) {
  const orig = mod[name];
  mod[name] = function (...a) { if (!(typeof a[0] === "object" && a[0]?.path)) check(hostOf(a), name); return orig.apply(this, a); };
}
const lookup = dns.lookup;
dns.lookup = function (host, ...rest) { check(host, "dns"); return lookup.call(this, host, ...rest); };
const plookup = dns.promises.lookup;
dns.promises.lookup = function (host, ...rest) { check(host, "dns"); return plookup.call(this, host, ...rest); };
