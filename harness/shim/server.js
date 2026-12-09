// Stand-in for the LibreChat page origin in stage 1: serves a page that loads the
// broker's real frontend/relay-agent.js, with the session token set as the README says.
const http = require("node:http"), fs = require("node:fs");
http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  if (u.pathname === "/assets/relay-agent.js") { res.writeHead(200, { "content-type": "text/javascript" }); return res.end(fs.readFileSync("/frontend/relay-agent.js")); }
  res.writeHead(200, { "content-type": "text/html" });
  res.end(`<!doctype html><title>LibreChat (shim)</title><script>
window.__BROKER_WS__=${JSON.stringify(process.env.BROKER_WS)};
window.__LIBRECHAT_TOKEN__=new URLSearchParams(location.search).get("token")||"";
</script><script src="/assets/relay-agent.js" defer></script><h1>LibreChat shim</h1>`);
}).listen(3080, () => console.log("shim on :3080"));
