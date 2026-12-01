// 本地调试服务器：把 Worker 跑在 127.0.0.1:8787，KV 用内存模拟。
// 用法：先起 agent（见 README），再 node tests/local_server.mjs
import fs from "node:fs";
import http from "node:http";

const src = fs.readFileSync(new URL("../worker/src/index.js", import.meta.url), "utf8");
const worker = (await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"))).default;

const kv = new Map();
const env = {
  KV: {
    get: async (k) => (kv.has(k) ? kv.get(k) : null),
    put: async (k, v) => { kv.set(k, v); },
  },
  AGENT_URL: "http://127.0.0.1:8000",
  AGENT_TOKEN: "localagent",
  ADMIN_TOKEN: "",   // 本地调试免口令
  HOOK_TOKEN: "",
  WECOM_KEY: "",     // 留空，避免误发到真实群
};
const ctx = { waitUntil: (p) => { p?.catch?.(() => {}); } };

http.createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks).toString("utf8");
    const headers = { ...req.headers };
    delete headers.host;
    delete headers["content-length"];
    const request = new Request("http://127.0.0.1:8787" + req.url, {
      method: req.method,
      headers,
      body: ["GET", "HEAD"].includes(req.method) || !body ? undefined : body,
    });
    const r = await worker.fetch(request, env, ctx);
    res.statusCode = r.status;
    r.headers.forEach((v, k) => res.setHeader(k, v));
    res.end(Buffer.from(await r.arrayBuffer()));
  } catch (e) {
    res.statusCode = 500;
    res.end(String(e));
  }
}).listen(8787, "127.0.0.1", () => console.log("READY http://127.0.0.1:8787"));
