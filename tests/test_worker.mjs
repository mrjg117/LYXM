// 本地集成测试：mock 隧道/企微，验证 Worker 页面、批量 API、转发与去重。
import fs from "node:fs";

const src = fs.readFileSync(new URL("../worker/src/index.js", import.meta.url), "utf8");
const worker = (await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"))).default;

const calls = [];
globalThis.fetch = async (url, opts = {}) => {
  calls.push({ url: String(url), opts });
  if (String(url).startsWith("https://agent.test")) {
    return new Response(JSON.stringify({ ok: true, echoed: JSON.parse(opts.body || "{}") }), {
      status: 200, headers: { "Content-Type": "application/json" },
    });
  }
  if (String(url).startsWith("https://qyapi.weixin.qq.com")) {
    return new Response(JSON.stringify({ errcode: 0, errmsg: "ok" }), { status: 200 });
  }
  return new Response("not found", { status: 404 });
};

function makeKV() {
  const m = new Map();
  return {
    get: async (k) => (m.has(k) ? m.get(k) : null),
    put: async (k, v) => { m.set(k, v); },
    _m: m,
  };
}

const env = {
  KV: makeKV(),
  ADMIN_TOKEN: "admin",
  AGENT_TOKEN: "agent-secret",
  HOOK_TOKEN: "hook-secret",
  WECOM_KEY: "default-key",
  AGENT_URL: "https://agent.test",
};
const ctx = { waitUntil: (p) => { p?.catch?.(() => {}); } };

const checks = [];
function check(name, cond, detail = "") {
  checks.push([name, !!cond]);
  console.log((cond ? "PASS " : "FAIL ") + name + (detail ? " | " + JSON.stringify(detail) : ""));
}
const req = (path, method = "GET", body, token = "admin") =>
  new Request("https://worker.test" + path, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { "X-Admin-Token": token } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const jsonOf = async (r) => r.json();

// 1. 页面与鉴权
let r = await worker.fetch(req("/"), env, ctx);
let text = await r.text();
check("page loads", r.status === 200 && text.includes("批量设置"), r.status);
check("page has new controls", ["forward-set", "template-patch", "settings-write", "backup", "pwd-admin", "reboot", "importDevs", "method", "tplId"]
  .every((k) => text.includes(k)));
r = await worker.fetch(req("/api/state", "GET", undefined, ""), env, ctx);
check("auth required", r.status === 401, r.status);

// 2. 设备导入 / 配置 / 规则
r = await worker.fetch(req("/api/devices/import", "POST", { ips: ["192.168.1.2", "192.168.1.3", "bad"] }), env, ctx);
let j = await jsonOf(r);
check("import devices", j.ok && j.total === 2, j);
await worker.fetch(req("/api/config", "POST", { defaultWecomKey: "cfg-key" }), env, ctx);
await worker.fetch(req("/api/rules", "POST", { rules: { "192.168.1.2": { target: "none" } } }), env, ctx);

// 3. 批量：转发 / 正则预览
calls.length = 0;
r = await worker.fetch(req("/api/batch", "POST", {
  action: "forward-set", ids: ["192.168.1.2"], slot: 1, method: "90",
  forward: { LYWEB_API_URL: "https://worker.test/hook/sms?t=hook-secret" },
}), env, ctx);
j = await jsonOf(r);
let payload = JSON.parse(calls[0].opts.body);
check("batch forward-set", j.ok && j.total === 1 && payload.method === "90"
  && payload.forward.LYWEB_API_URL.includes("/hook/sms"), payload);

calls.length = 0;
r = await worker.fetch(req("/api/batch", "POST", {
  action: "config-regex", ids: ["192.168.1.2", "192.168.1.3"],
  pattern: "OLD", replacement: "NEW", flags: "im", preview: true,
}), env, ctx);
j = await jsonOf(r);
check("batch config-regex preview", j.ok && j.total === 2
  && calls.every((c) => JSON.parse(c.opts.body).preview === true), j.total);

// 4. 短信转发 + 去重
calls.length = 0;
r = await worker.fetch(req("/hook/sms?t=hook-secret", "POST", {
  from: "13800138000", content: "验证码 1234", DEV_ID: "devA", slot: 1,
}), env, ctx);
j = await jsonOf(r);
let wecom = calls.find((c) => c.url.startsWith("https://qyapi.weixin.qq.com"));
check("sms forwarded to wecom", j.ok && !!wecom
  && JSON.parse(wecom.opts.body).text.content.includes("验证码 1234"), j);

calls.length = 0;
r = await worker.fetch(req("/hook/sms?t=hook-secret", "POST", {
  from: "13800138000", content: "验证码 1234", DEV_ID: "devA", slot: 1,
}), env, ctx);
j = await jsonOf(r);
check("sms dedup", j.duplicate === true && calls.length === 0, j);

r = await worker.fetch(req("/hook/sms?t=wrong", "POST", { content: "x" }), env, ctx);
check("hook token enforced", r.status === 403, r.status);

// 5. 删除设备并清理规则
r = await worker.fetch(req("/api/devices/delete", "POST", { ids: ["192.168.1.2"] }), env, ctx);
j = await jsonOf(r);
r = await worker.fetch(req("/api/state"), env, ctx);
let state = await jsonOf(r);
check("delete + prune rules", j.ok && j.total === 1
  && state.devices.length === 1 && !state.rules["192.168.1.2"], { j, rules: state.rules });

const failed = checks.filter(([, ok]) => !ok).map(([n]) => n);
console.log(`\n${checks.length - failed.length}/${checks.length} passed`);
if (failed.length) process.exitCode = 1;
