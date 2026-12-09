// SIMULATED LLM (OpenAI-compatible chat completions). Stands in for a paid model API.
// Deterministic: "search: <q>" -> calls the MCP search tool; "fetch: <source> <id>" -> fetch tool;
// after a tool result it replies with the tool output verbatim so the test can read it in the UI.
const http = require("node:http");
const textOf = (c) => typeof c === "string" ? c : Array.isArray(c) ? c.map((p) => p.text ?? "").join("") : "";
http.createServer((req, res) => {
  if (req.method === "GET") { res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify({ object: "list", data: [{ id: "sim-llm", object: "model" }] })); }
  let raw = ""; req.on("data", (d) => (raw += d)); req.on("end", () => {
    const body = JSON.parse(raw || "{}"); const msgs = body.messages || []; const last = msgs.at(-1) || {};
    const tools = (body.tools || []).map((t) => t.function?.name).filter(Boolean);
    const lastUser = textOf([...msgs].reverse().find((m) => m.role === "user")?.content).trim();
    let content = null, call = null;
    if (last.role === "tool") content = "TOOL RESULT >>>\n" + textOf(last.content);
    else {
      const s = /^search:\s*(.+)$/is.exec(lastUser), f = /^fetch:\s*(\S+)\s+(\S+)$/i.exec(lastUser);
      const pick = (p) => tools.find((n) => n.startsWith(p));
      if (s && pick("search")) call = { name: pick("search"), args: { query: s[1] } };
      else if (f && pick("fetch")) call = { name: pick("fetch"), args: { source: f[1], id: f[2] } };
      else content = (s || f) ? `NO MCP TOOLS OFFERED TO MODEL (tools: ${tools.join(",") || "none"})` : "sim-llm: " + lastUser.slice(0, 60);
    }
    console.log(JSON.stringify({ stream: !!body.stream, last: last.role, tools, call, lastUser: lastUser.slice(0, 80) }));
    const base = { id: "chatcmpl-sim", created: Math.floor(Date.now() / 1000), model: body.model || "sim-llm" };
    const tc = call && [{ index: 0, id: "call_" + Math.random().toString(36).slice(2, 10), type: "function", function: { name: call.name, arguments: JSON.stringify(call.args) } }];
    if (!body.stream) {
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ ...base, object: "chat.completion", choices: [{ index: 0, message: { role: "assistant", content, ...(tc ? { tool_calls: tc.map(({ index, ...t }) => t) } : {}) }, finish_reason: tc ? "tool_calls" : "stop" }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } }));
    }
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
    const chunk = (delta, finish = null, extra = {}) => res.write(`data: ${JSON.stringify({ ...base, object: "chat.completion.chunk", choices: [{ index: 0, delta, finish_reason: finish }], ...extra })}\n\n`);
    chunk({ role: "assistant", content: "" });
    if (tc) chunk({ tool_calls: tc }); else chunk({ content });
    chunk({}, tc ? "tool_calls" : "stop");
    res.write(`data: ${JSON.stringify({ ...base, object: "chat.completion.chunk", choices: [], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } })}\n\n`);
    res.end("data: [DONE]\n\n");
  });
}).listen(8000, () => console.log("sim-llm on :8000"));
