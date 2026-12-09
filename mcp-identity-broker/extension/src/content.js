// Bridges the LibreChat page and the extension's service worker. Runs only on the LibreChat
// origin(s) baked into the manifest. Accepts messages only from this same window and origin.
(function () {
  "use strict";
  let info = null;
  const announce = () => { if (info) window.postMessage({ source: "mcp-broker-ext", type: "ready", version: info.version, hosts: info.hosts }, location.origin); };
  chrome.runtime.sendMessage({ type: "info" }, (r) => { if (r) { info = r; announce(); } });
  window.addEventListener("message", (ev) => {
    if (ev.source !== window || ev.origin !== location.origin) return;
    const d = ev.data;
    if (!d || d.source !== "mcp-broker-page") return;
    if (d.type === "ping") announce();
    if (d.type === "fetch" && typeof d.id === "string" && d.request) {
      chrome.runtime.sendMessage({ type: "fetch", request: d.request }, (result) => {
        const r = result || { error: { kind: "network", message: (chrome.runtime.lastError && chrome.runtime.lastError.message) || "extension error" } };
        window.postMessage({ source: "mcp-broker-ext", type: "result", id: d.id, result: r }, location.origin);
      });
    }
  });
})();
