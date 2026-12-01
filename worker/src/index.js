// lvyou-console — 云上批量控制 + 短信转发到企微群
// 存储：KV 一个 namespace。无 D1 / R2。
// 板子访问：经 NAS 上的 agent（隧道暴露），本 Worker 不碰 Digest/MD5。

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });

const ok = (data = {}) => json({ ok: true, ...data });
const fail = (msg, status = 400) => json({ ok: false, error: msg }, status);

// ---------------- KV 键 ----------------
const K = {
  devices: "devices",            // [{id,ip,name,group,slot,user,pass,...}]
  rules: "rules",                // {deviceId: {target: "wecom"|"none", wecomKey: "..."}}
  config: "config",              // {defaultWecomKey, scanCidr, deviceUser, devicePass}
  seen: (h) => `sms:${h}`,       // 去重，TTL 60s
};

const getJSON = async (KV, key, fallback) => {
  const v = await KV.get(key, "text");
  if (!v) return fallback;
  try { return JSON.parse(v); } catch { return fallback; }
};

// ---------------- 鉴权 ----------------
// 页面：Header X-Admin-Token 或 ?token=；webhook 用独立 path token。
function authed(request, env, url) {
  const ADMIN = env.ADMIN_TOKEN || "";
  if (!ADMIN) return true; // 未配置口令时不拦（配合 Cloudflare Access 使用）
  const h = request.headers.get("X-Admin-Token") || "";
  const q = url.searchParams.get("token") || "";
  return h === ADMIN || q === ADMIN;
}

// ---------------- agent 调用 ----------------
const agentCall = async (env, path, options = {}) => {
  const base = (env.AGENT_URL || "").replace(/\/$/, "");
  if (!base) throw new Error("AGENT_URL 未配置");
  const headers = new Headers(options.headers || {});
  headers.set("Content-Type", "application/json");
  if (env.AGENT_TOKEN) headers.set("X-Agent-Token", env.AGENT_TOKEN);
  // Cloudflare Access Service Token：若 agent 域名挂了 Access，带机器身份头
  if (env.ACCESS_CLIENT_ID) headers.set("CF-Access-Client-Id", env.ACCESS_CLIENT_ID);
  if (env.ACCESS_CLIENT_SECRET) headers.set("CF-Access-Client-Secret", env.ACCESS_CLIENT_SECRET);
  const r = await fetch(base + path, { ...options, headers });
  const text = await r.text();
  let body;
  try { body = JSON.parse(text); } catch { body = { raw: text }; }
  if (!r.ok) throw new Error(body.error || `agent HTTP ${r.status}`);
  return body;
};

// ---------------- 企微转发 ----------------
async function sendWecom(ctx, key, content, env) {
  if (!key) return { ok: false, error: "未配置企微 key" };
  // 企微机器人限流 20 条/分钟：用 waitUntil 异步发送，不阻塞板子上报响应
  const task = fetch(`https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=${encodeURIComponent(key)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ msgtype: "text", text: { content: content.slice(0, 4000) } }),
  }).then((r) => r.json()).catch((e) => ({ errcode: -1, errmsg: String(e) }));
  if (ctx) ctx.waitUntil(task);
  return await task;
}

// 板子 WEB 接口 v1 上报解析：兼容常见字段名
function parseSms(body) {
  const d = body?.data ?? body ?? {};
  const from = d.from ?? d.FROM ?? d.phone ?? d.PHONE ?? d.src ?? d.sender ?? d.SIM1_PHNUM ?? "";
  const text = d.content ?? d.CONTENT ?? d.text ?? d.sms ?? d.SMS ?? d.body ?? "";
  const slot = d.slot ?? d.SID ?? d.sid ?? d.card ?? d.cardIndex ?? 1;
  const devId = d.deviceId ?? d.devId ?? d.DEV_ID ?? d.device ?? "";
  return { from, text, slot, devId };
}

async function hashText(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

// 设备列表变更后同步清理转发规则
async function pruneRules(KV, devices) {
  const ids = new Set(devices.map((d) => d.id || d.ip));
  const rules = await getJSON(KV, K.rules, {});
  const next = {};
  for (const [k, v] of Object.entries(rules)) if (ids.has(k)) next[k] = v;
  await KV.put(K.rules, JSON.stringify(next));
}

function parseIps(input) {
  const raw = Array.isArray(input) ? input : String(input || "").split(/[\r\n,; \t]+/);
  return [...new Set(raw.map((s) => String(s).trim()).filter((s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s)))];
}

// ---------------- 路由 ----------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const p = url.pathname;

    // 短信上报：板子 WEB 接口 v1 指向 /hook/sms?t=<HOOK_TOKEN>
    if (p === "/hook/sms") {
      const ht = env.HOOK_TOKEN || env.ADMIN_TOKEN || "";
      if (ht && url.searchParams.get("t") !== ht) return fail("bad token", 403);
      let body;
      try { body = await request.json(); } catch { return fail("bad json"); }
      const sms = parseSms(body);
      if (!sms.text) return fail("empty sms");

      // 去重（KV，TTL 60s）
      const h = await hashText(`${sms.devId}|${sms.from}|${sms.text}`);
      if (await env.KV.get(K.seen(h))) return ok({ duplicate: true });
      ctx.waitUntil(env.KV.put(K.seen(h), "1", { expirationTtl: 60 }));

      // 按设备/卡选规则 → 企微 key
      const rules = await getJSON(env.KV, K.rules, {});
      const cfg = await getJSON(env.KV, K.config, {});
      const rule = rules[sms.devId] || {};
      const key = (typeof rule === "string" ? rule : rule.wecomKey) || env.WECOM_KEY || cfg.defaultWecomKey;
      const target = (typeof rule === "string" ? "wecom" : rule.target) || "wecom";
      if (target === "none") return ok({ skipped: true });

      const label = sms.slot ? `卡${sms.slot}` : "";
      const content = `【绿邮${label}】${sms.from}\n${sms.text}`;
      const res = await sendWecom(ctx, key, content, env);
      return ok({ forwarded: true, wecom: res });
    }

    // 页面和 API 需要管理口令
    if (!authed(request, env, url)) return fail("unauthorized", 401);

    if (p === "/" || p === "/index.html") return htmlPage();

    // 读状态
    if (p === "/api/state" && request.method === "GET") {
      const [devices, rules, config] = await Promise.all([
        getJSON(env.KV, K.devices, []),
        getJSON(env.KV, K.rules, {}),
        getJSON(env.KV, K.config, {}),
      ]);
      return ok({ devices, rules, config: { ...config, defaultWecomKey: mask(config.defaultWecomKey) } });
    }

    // 保存配置
    if (p === "/api/config" && request.method === "POST") {
      const b = await request.json();
      const old = await getJSON(env.KV, K.config, {});
      const next = { ...old, ...b };
      if (b.defaultWecomKey === "__keep__") next.defaultWecomKey = old.defaultWecomKey;
      await env.KV.put(K.config, JSON.stringify(next));
      return ok();
    }

    // 保存设备（增删改），同步清理失效规则
    if (p === "/api/devices" && request.method === "POST") {
      const b = await request.json();
      if (!Array.isArray(b.devices)) return fail("devices 必须是数组");
      await env.KV.put(K.devices, JSON.stringify(b.devices));
      await pruneRules(env.KV, b.devices);
      return ok({ count: b.devices.length });
    }

    // 批量导入设备（IP 列表，已存在的保留别名/分组）
    if (p === "/api/devices/import" && request.method === "POST") {
      const b = await request.json().catch(() => ({}));
      const ips = parseIps(b.ips ?? b.text);
      if (!ips.length) return fail("没有合法 IP");
      const old = await getJSON(env.KV, K.devices, []);
      const byIp = new Map(old.map((d) => [d.ip, d]));
      for (const ip of ips) {
        const prev = byIp.get(ip) || {};
        byIp.set(ip, { ...prev, ip, id: prev.id || ip, name: prev.name || ip });
      }
      const merged = [...byIp.values()];
      await env.KV.put(K.devices, JSON.stringify(merged));
      return ok({ added: ips.length, total: merged.length, devices: merged });
    }

    // 批量删除设备（只删控制台记录，不影响板子）
    if (p === "/api/devices/delete" && request.method === "POST") {
      const b = await request.json();
      const ids = new Set(b.ids || []);
      const old = await getJSON(env.KV, K.devices, []);
      const next = old.filter((d) => !ids.has(d.id || d.ip));
      await env.KV.put(K.devices, JSON.stringify(next));
      await pruneRules(env.KV, next);
      return ok({ removed: old.length - next.length, total: next.length });
    }

    // 保存转发规则
    if (p === "/api/rules" && request.method === "POST") {
      const b = await request.json();
      await env.KV.put(K.rules, JSON.stringify(b.rules || {}));
      return ok();
    }

    // 自动扫设备：调 NAS agent 扫网段，结果合并进 KV
    if (p === "/api/scan" && request.method === "POST") {
      const cfg = await getJSON(env.KV, K.config, {});
      const b = await request.json().catch(() => ({}));
      const cidr = b.cidr || cfg.scanCidr || "192.168.1.0/24";
      const found = await agentCall(env, "/scan", {
        method: "POST",
        body: JSON.stringify({
          cidr,
          user: b.user || cfg.deviceUser || "admin",
          pass: b.pass || cfg.devicePass || "admin",
        }),
      });
      const list = Array.isArray(found.devices) ? found.devices : [];
      const old = await getJSON(env.KV, K.devices, []);
      const byIp = new Map(old.map((d) => [d.ip, d]));
      for (const d of list) {
        const prev = byIp.get(d.ip) || {};
        byIp.set(d.ip, { ...prev, ...d, id: prev.id || d.id || d.ip, name: prev.name || d.name || d.ip });
      }
      const merged = [...byIp.values()];
      await env.KV.put(K.devices, JSON.stringify(merged));
      if (!cfg.scanCidr) { cfg.scanCidr = cidr; await env.KV.put(K.config, JSON.stringify(cfg)); }
      return ok({ found: list.length, total: merged.length, devices: merged });
    }

    // 批量操作：sms / dial / wifi-set / sim-set / forward-set /
    //           config-read / config-write / config-regex / ota-check / ota-upgrade / status
    if (p === "/api/batch" && request.method === "POST") {
      const b = await request.json();
      const action = b.action;
      const ids = b.ids || [];
      const devices = await getJSON(env.KV, K.devices, []);
      const cfg = await getJSON(env.KV, K.config, {});
      const picked = devices.filter((d) => ids.includes(d.id || d.ip));
      if (!picked.length) return fail("未选择设备");

      const extra = {};
      const keys = ["phone", "content", "wifi_ssid", "wifi_pwd", "sim1", "sim2",
                    "method", "forward", "pattern", "replacement", "flags", "preview",
                    "profile", "tts", "duration", "tts_times", "tts_pause", "after_action",
                    "old_pwd", "new_pwd", "settings", "templates"];
      for (const k of keys) if (b[k] !== undefined) extra[k] = b[k];

      const results = [];
      // 并发但限量：每批 8 个，避免隧道/板子压力过大
      for (let i = 0; i < picked.length; i += 8) {
        const batch = picked.slice(i, i + 8);
        const settled = await Promise.all(batch.map(async (d) => {
          try {
            const payload = {
              ip: d.ip,
              user: d.user || cfg.deviceUser || "admin",
              password: d.pass || cfg.devicePass || "admin",
              slot: b.slot || 1,
              ...extra,
            };
            const r = await agentCall(env, `/cmd/${action}`, { method: "POST", body: JSON.stringify(payload) });
            return { id: d.id || d.ip, ip: d.ip, ...r };
          } catch (e) {
            return { id: d.id || d.ip, ip: d.ip, ok: false, error: String(e.message || e) };
          }
        }));
        results.push(...settled);
      }
      return ok({ action, total: results.length, results });
    }

    return json({ error: "not found" }, 404);
  },
};

function mask(s) {
  if (!s) return "";
  return s.length <= 8 ? "****" : s.slice(0, 4) + "****" + s.slice(-4);
}

// ---------------- 通道与模板预设 ----------------
// method 编号来自真机 X31v158/X32v162 页面实测（注意 11 是企微+来电接听录音，13 才是钉钉）
const CHANNELS = [
  { m: "90", name: "自定义 WEB 接口 (v1)", fields: ["LYWEB_API_URL"] },
  { m: "10", name: "企业微信群 Webhook", fields: ["WDF_CWH_URL1"] },
  { m: "11", name: "企业微信 + 来电接听录音", fields: ["WDF_CWH_URL1", "telRecordUrl"] },
  { m: "13", name: "钉钉群 Webhook", fields: ["WDF_CWH_URL1"] },
  { m: "16", name: "飞书群 Webhook", fields: ["WDF_CWH_URL1"] },
  { m: "22", name: "Server酱 3", fields: ["SC3_URL"] },
  { m: "21", name: "Server酱 Turbo", fields: ["SCT_SEND_KEY"] },
  { m: "30", name: "PushPlus", fields: ["PPToken"] },
  { m: "35", name: "WxPusher", fields: ["WPappToken", "WPUID", "WPTopicId"] },
  { m: "1", name: "Bark", fields: ["BARK_DEVICE_KEY0"] },
  { m: "8", name: "SMTP 邮件", fields: ["SMTP_SERVER", "SMTP_PORT", "SMTP_ACCOUNT", "SMTP_PASSWORD", "SMTP_TO_EMAIL"] },
  { m: "0", name: "开发者模式", fields: [] },
];

// 简洁模板预设：只用板子默认系统字段，用户不需要自定义字段
const TPL_PRESETS = {
  "501": { name: "短信 · 简洁", body: JSON.stringify({
    msgtype: "text",
    text: { content: "【{{msIsdn}}】{{smsBd}}\n{{phNum}} · {{scName}} · {{smsTs|$ts2yyyymmddhhmmss('-',':')}}" }
  }, null, 2) },
  "603": { name: "来电 · 简洁", body: JSON.stringify({
    msgtype: "text",
    text: { content: "【未接来电】{{phNum}}\n{{telStartTs|$ts2hhmmss(':')}} · SIM{{slot}}" }
  }, null, 2) },
  "695": { name: "录音 · 语音", body: JSON.stringify({
    msgtype: "voice", voice: { media_id: "{{telMediaId}}" }
  }, null, 2) },
  "100": { name: "上线 · WiFi", body: JSON.stringify({
    msgtype: "text", text: { content: "【上线】{{devId}} · WiFi {{ssid}}" }
  }, null, 2) },
  "101": { name: "上线 · 卡1", body: JSON.stringify({
    msgtype: "text", text: { content: "【上线】{{devId}} · 卡1 {{msIsdn}} · {{ip}}" }
  }, null, 2) },
  "102": { name: "上线 · 卡2", body: JSON.stringify({
    msgtype: "text", text: { content: "【上线】{{devId}} · 卡2 {{msIsdn}} · {{ip}}" }
  }, null, 2) },
};
const TPL_IDS = [
  ["501", "新短信"], ["502", "短信外发成功"], ["503", "送达报告"],
  ["603", "来电挂断"], ["601", "来电振铃"], ["602", "来电接通"],
  ["695", "录音上报"], ["696", "录音失败"],
  ["100", "WiFi上线"], ["101", "卡1上线"], ["102", "卡2上线"],
  ["204", "SIM就绪"], ["205", "SIM弹出"], ["209", "SIM错误"],
];

// ---------------- 页面 ----------------
function htmlPage() {
  const html = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LYXM · 绿邮批量控制台</title>
<style>
:root{color-scheme:dark;--primary:#3b82f6;--primary-dark:#2563eb;--primary-glow:rgba(59,130,246,.25);--success:#22c55e;--success-glow:rgba(34,197,94,.2);--danger:#ef4444;--danger-glow:rgba(239,68,68,.2);--warning:#f59e0b;--warning-glow:rgba(245,158,11,.2);--bg:#0b0f19;--surface:#111827;--card:#1a2035;--card-hover:#243050;--input:#0f1629;--fg:#f1f5f9;--mut:#94a3b8;--dim:#64748b;--line:#1e293b;--line2:#334155;--r:10px;--r-lg:14px}
body.light{--bg:#f8fafc;--surface:#f1f5f9;--card:#fff;--card-hover:#f8fafc;--input:#f1f5f9;--fg:#0f172a;--mut:#475569;--dim:#94a3b8;--line:#e2e8f0;--line2:#cbd5e1}
*{box-sizing:border-box;margin:0;padding:0}body{background:var(--bg);color:var(--fg);font:14px/1.5 Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
input,select,textarea{background:var(--input);border:1px solid var(--line);border-radius:8px;color:var(--fg);padding:9px 12px;font-size:13px;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--primary-glow)}
textarea{width:100%;min-height:70px;resize:vertical;font:12px/1.5 ui-monospace,monospace}
button{background:linear-gradient(135deg,var(--primary),var(--primary-dark));color:#fff;border:0;border-radius:8px;padding:9px 14px;font-size:13px;cursor:pointer;white-space:nowrap}
button:hover{box-shadow:0 0 0 3px var(--primary-glow)}button.ghost{background:var(--card);border:1px solid var(--line2);color:var(--fg)}
button.danger{background:var(--danger)}button.sm{padding:6px 10px;font-size:12px}
.header{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:16px 24px;background:var(--surface);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20}
.brand{display:flex;align-items:center;gap:12px}.logo{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,var(--primary),#8b5cf6);display:grid;place-items:center;font-weight:800;font-size:15px;color:#fff}
.brand h1{font-size:17px;letter-spacing:-.02em}.brand p{font-size:12px;color:var(--mut)}
.head-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.main{max-width:1440px;margin:0 auto;padding:22px 24px 40px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:16px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:var(--r-lg);padding:16px;display:flex;align-items:center;gap:14px}
.stat-icon{width:44px;height:44px;border-radius:10px;display:grid;place-items:center;font-size:18px;font-weight:700}
.stat.online .stat-icon{background:var(--success-glow);color:var(--success)}.stat.offline .stat-icon{background:var(--danger-glow);color:var(--danger)}
.stat.total .stat-icon{background:var(--primary-glow);color:var(--primary)}.stat.sim .stat-icon{background:var(--warning-glow);color:var(--warning)}
.stat .v{font-size:24px;font-weight:700;line-height:1.1}.stat .l{font-size:12px;color:var(--mut)}
.scanbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:12px;margin-bottom:16px}
.scanbar .grow{flex:1;min-width:180px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:var(--r-lg);padding:16px;margin-bottom:16px}
.tabs{display:flex;gap:6px;margin-bottom:14px}.tab{padding:7px 14px;border-radius:8px;background:transparent;color:var(--mut);border:1px solid transparent}
.tab.active{background:var(--primary-glow);color:var(--primary);border-color:var(--primary)}
.msg-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.msg-row .grow{flex:1;min-width:200px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin:18px 0 10px}
.toolbar-l,.toolbar-r{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.selbar{display:flex;align-items:center;gap:10px;margin-bottom:12px;color:var(--mut);font-size:13px}
.tabbar{display:flex;gap:18px;border-bottom:1px solid var(--line);margin-bottom:14px}
.tabbar button{background:none;color:var(--mut);border-radius:0;border-bottom:2px solid transparent;padding:8px 2px}
.tabbar button.active{color:var(--primary);border-bottom-color:var(--primary)}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:14px}
.device{background:var(--card);border:1px solid var(--line);border-radius:var(--r-lg);padding:14px;position:relative}
.device.sel{border-color:var(--primary);box-shadow:0 0 0 2px var(--primary-glow)}
.device-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px}
.cbx{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--mut);cursor:pointer}.cbx input{width:15px;height:15px;accent-color:var(--primary)}
.status{font-size:11px;padding:3px 9px;border-radius:20px;background:var(--success-glow);color:var(--success)}
.status.off{background:var(--danger-glow);color:var(--danger)}
.dname{font-size:15px;font-weight:700;margin-bottom:2px}.dip{font:12px ui-monospace,monospace;color:var(--mut)}
.dmac{font:11px ui-monospace,monospace;color:var(--dim);margin-top:2px}
.sims{margin:12px 0;border-top:1px solid var(--line);padding-top:10px}
.sim{display:flex;align-items:center;gap:8px;margin-bottom:6px;font-size:12px}
.sim .tag{font-size:10px;padding:2px 6px;border-radius:4px;background:var(--primary-glow);color:var(--primary)}
.sim .op{color:var(--mut)}.sim .sig{margin-left:auto;color:var(--success)}.sim .num{font-family:ui-monospace,monospace}
.dmeta{display:flex;justify-content:space-between;font-size:11px;color:var(--dim);margin-bottom:10px}
.dact{display:flex;gap:6px;border-top:1px solid var(--line);padding-top:10px}
.empty{grid-column:1/-1;text-align:center;padding:60px 20px;color:var(--mut)}.empty b{display:block;color:var(--fg);font-size:16px;margin-bottom:8px}
.footer{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:18px}
.footer>div{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:12px}
.footer h3{font-size:12px;color:var(--mut);margin-bottom:8px}.hint{font-size:12px;color:var(--mut);word-break:break-all}
.log{white-space:pre-wrap;font:12px/1.5 ui-monospace,monospace;color:var(--mut);max-height:200px;overflow:auto}
.mask{position:fixed;inset:0;background:rgba(0,0,0,.6);display:none;align-items:center;justify-content:center;z-index:50;padding:20px}
.mask.on{display:flex}.modal{background:var(--card);border:1px solid var(--line2);border-radius:var(--r-lg);width:min(560px,100%);max-height:86vh;overflow:auto;box-shadow:0 20px 60px rgba(0,0,0,.5)}
.mhead{display:flex;justify-content:space-between;align-items:center;padding:16px 18px;border-bottom:1px solid var(--line)}.mhead h3{font-size:15px}
.mbody{padding:18px}.mbody .row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;align-items:center}
.mbody label{display:block;font-size:12px;color:var(--mut);margin:10px 0 4px}
.mfoot{display:flex;gap:8px;justify-content:flex-end;padding:14px 18px;border-top:1px solid var(--line)}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line)}th{color:var(--mut);font-weight:500}
</style></head><body>
<header class="header"><div class="brand"><div class="logo">LY</div><div><h1>LYXM 绿邮批量控制台</h1><p>Worker + KV · NAS 隧道 · 企微群转发</p></div></div>
<div class="head-actions"><input type="password" id="token" placeholder="管理口令" style="width:150px">
<button class="sm" onclick="saveToken()">设置口令</button><button class="sm ghost" onclick="load()">刷新</button><button class="sm ghost" onclick="toggleTheme()">主题</button></div></header>
<main class="main">
<div class="stats">
<div class="stat online"><div class="stat-icon">●</div><div><div class="v" id="stOn">0</div><div class="l">在线</div></div></div>
<div class="stat offline"><div class="stat-icon">●</div><div><div class="v" id="stOff">0</div><div class="l">离线</div></div></div>
<div class="stat total"><div class="stat-icon">▦</div><div><div class="v" id="stTotal">0</div><div class="l">设备</div></div></div>
<div class="stat sim"><div class="stat-icon">▤</div><div><div class="v" id="stSim">0</div><div class="l">SIM 卡</div></div></div>
</div>
<div class="scanbar"><input id="cidr" placeholder="192.168.1.0/24" style="width:150px">
<input id="duser" placeholder="设备用户 admin" style="width:130px"><input id="dpass" placeholder="设备密码 admin" style="width:130px">
<button onclick="scan()">扫描设备</button><input id="wkey" class="grow" placeholder="默认企微 key（留空用环境变量 WECOM_KEY）">
<button class="ghost" onclick="saveCfg()">保存配置</button></div>
<section class="panel"><div class="tabs">
<button class="tab active" id="tabQuick" onclick="setMode('quick')">快速短信</button>
<button class="tab" id="tabChannel" onclick="setMode('channel')">转发通道</button>
<button class="tab" id="tabCall" onclick="setMode('call')">语音 / 来电</button>
<button class="tab" id="tabTpl" onclick="setMode('tpl')">转发模板</button>
<button class="tab" id="tabBasic" onclick="setMode('basic')">基础管理</button>
</div>
<div id="modeQuick"><div class="msg-row"><input id="smsPhone" placeholder="目标手机号" style="width:160px"><input id="smsText" class="grow" placeholder="短信内容（验证码等）">
<select id="slot"><option value="1">卡1</option><option value="2">卡2</option></select><button onclick="batch('sms')">批量发短信</button></div></div>
<div id="modeChannel" style="display:none">
<div class="msg-row"><select id="method" style="width:260px"></select><button class="ghost sm" onclick="pointToConsole()">指向本控制台</button><button class="ghost sm" onclick="channelFields()">填入通道字段</button><button onclick="batch('forward-set')">批量写通道</button></div>
<label style="display:block;font-size:12px;color:var(--mut);margin:10px 0 4px">通道参数（key=value，每行一个）</label>
<textarea id="forwardJson" style="min-height:90px" placeholder='{"WDF_CWH_URL1":"https://qyapi.weixin.qq.com/..."}'></textarea>
<p class="hint" style="margin-top:6px">选通道后点「填入通道字段」生成模板，再改地址/key。method=11 为企业微信+来电接听录音。</p></div>
<div id="modeCall" style="display:none">
<div class="msg-row" style="margin-bottom:8px"><label style="font-size:12px;color:var(--mut)">接听方式</label><select id="cimd" style="width:150px"><option value="0">不接听</option><option value="1">自动接听</option><option value="2" selected>接听并录音</option><option value="3">自动挂断</option></select>
<label style="font-size:12px;color:var(--mut)">响铃 N 声</label><input id="cirn" value="2" style="width:60px">
<label style="font-size:12px;color:var(--mut)">最大时长(秒)</label><input id="cims" value="12" style="width:70px">
<label style="font-size:12px;color:var(--mut)">卡</label><select id="callSlot" style="width:80px"><option value="1">卡1</option><option value="2">卡2</option><option value="both">双卡</option></select>
<button onclick="writeCall()">批量设置来电</button></div>
<p class="hint">录音建议 ≤15 秒。启用录音需把通道切到 method=11（企业微信+来电接听录音），录音以语音消息发到群。板子本身不支持语音转文字。</p></div>
<div id="modeTpl" style="display:none">
<div class="msg-row"><select id="tplId" style="width:200px" onchange="loadTpl()"></select><select id="tplPreset" style="width:180px"></select>
<button class="ghost sm" onclick="applyTplPreset()">套用预设</button><button onclick="writeTpl()">批量写入模板</button><button class="ghost sm" onclick="batch('template-read')">读取当前模板</button></div>
<textarea id="tplBody" style="min-height:150px;margin-top:8px" placeholder='{"msgtype":"text","text":{"content":"【{{msIsdn}}】{{smsBd}}"}}'></textarea>
<p class="hint" style="margin-top:6px">只改选中消息 ID 的模板，其他段和型号差异字段原样保留。用 {{系统字段}} 引用，字段列表见下方「系统参数」。</p></div>
<div id="modeBasic" style="display:none">
<div class="msg-row" style="margin-bottom:8px">
<button class="ghost sm" onclick="openModal('numbers')">改号码 / 备注</button><button class="ghost sm" onclick="openModal('wifi')">WiFi</button>
<button class="ghost sm" onclick="openModal('ota')">OTA</button><button class="ghost sm" onclick="openModal('pwd')">改密码</button>
<button class="ghost sm" onclick="batch('backup')">备份配置</button><button class="danger sm" onclick="confirmReboot()">重启</button></div>
<div class="msg-row"><button class="ghost sm" onclick="batch('settings-read')">读取运行参数</button><button class="ghost sm" onclick="openModal('settings')">来电应答/运行参数</button>
<button class="ghost sm" onclick="openModal('config')">高级：正则替换</button><button class="ghost sm" onclick="openModal('manage')">清单</button><button class="danger sm" onclick="deleteSel()">删除</button></div></div>
</section>
<div class="toolbar"><div class="toolbar-l"><input id="search" placeholder="搜索设备 / IP / 分组 / 号码" style="width:230px">
<select id="groupFilter" style="width:130px"><option value="">全部分组</option></select></div>
<div class="toolbar-r"><button class="ghost sm" onclick="openModal('tplFields')">系统字段</button><button class="sm" onclick="openModal('basic')">批量设置</button><button class="ghost sm" onclick="openModal('manage')">清单</button></div></div>
<div class="selbar"><label class="cbx"><input type="checkbox" id="selAll" onchange="toggleAll()"> 全选</label><span id="selCount">已选择 0 台</span></div>
<div class="tabbar"><button class="active">设备列表 (<span id="devCount">0</span>)</button><button onclick="openModal('numbers')">号码列表 (<span id="simCount">0</span>)</button></div>
<div class="cards" id="cards"></div>
<div class="footer"><div><h3>板子上报地址（WEB 接口 v1）</h3><div class="hint" id="hookHint"></div></div><div><h3>结果 / 日志</h3><div class="log" id="log">就绪</div></div></div>
</main>
<div class="mask" id="mask"><div class="modal"><div class="mhead"><h3 id="mTitle"></h3><button class="sm ghost" onclick="closeModal()">关闭</button></div><div class="mbody" id="mBody"></div><div class="mfoot" id="mFoot"></div></div></div>
<script>
const CHANNELS=${JSON.stringify(CHANNELS)};
const TPL_PRESETS=${JSON.stringify(TPL_PRESETS)};
const TPL_IDS=${JSON.stringify(TPL_IDS)};
const $=id=>document.getElementById(id);const val=id=>{const e=$(id);return e?e.value:''};
let TOKEN=localStorage.getItem('lc_token')||''; $('token').value=TOKEN;
let DEVS=[],RULES={},SEL=new Set(),MODE='quick',TPLS={};
function log(s){$('log').textContent+=(typeof s==='string'?s:JSON.stringify(s,null,1))+'\\n';$('log').scrollTop=1e9;}
async function api(path,method='GET',body){const r=await fetch(path,{method,headers:{'Content-Type':'application/json','X-Admin-Token':TOKEN},body:body?JSON.stringify(body):undefined});const j=await r.json();if(!r.ok||j.ok===false)throw new Error(j.error||('HTTP '+r.status));return j;}
function saveToken(){TOKEN=$('token').value;localStorage.setItem('lc_token',TOKEN);log('口令已设置');load();}
function toggleTheme(){document.body.classList.toggle('light');}
function setMode(m){MODE=m;
['Quick','Channel','Call','Tpl','Basic'].forEach(k=>{const e=$('mode'+k);if(e)e.style.display=(k.toLowerCase()===m)?'block':'none';});
['Quick','Channel','Call','Tpl','Basic'].forEach(k=>{const e=$('tab'+k);if(e)e.classList.toggle('active',k.toLowerCase()===m);});
if(m==='channel'&&!$('method').options.length)initChannels();
if(m==='tpl'&&!$('tplId').options.length)initTpls();}
function initChannels(){const sel=$('method');sel.innerHTML=CHANNELS.map(c=>'<option value="'+c.m+'">'+c.m+' · '+c.name+'</option>').join('');}
function channelFields(){const c=CHANNELS.find(x=>x.m===$('method').value);if(!c)return;const o={};c.fields.forEach(k=>o[k]='');$('forwardJson').value=JSON.stringify(o,null,2);log('已生成 '+c.name+' 字段模板');}
function initTpls(){$('tplId').innerHTML=TPL_IDS.map(x=>'<option value="'+x[0]+'">'+x[0]+' · '+x[1]+'</option>').join('');
$('tplPreset').innerHTML='<option value="">-- 预设模板 --</option>'+Object.entries(TPL_PRESETS).map(([k,v])=>'<option value="'+k+'">'+v.name+'</option>').join('');loadTpl();}
function loadTpl(){const id=val('tplId'),p=TPL_PRESETS[id];$('tplBody').value=(TPLS[id]&&TPLS[id].body)||(p?p.body:'');}
function applyTplPreset(){const id=val('tplId'),p=TPL_PRESETS[val('tplPreset')];if(!p)return log('该消息 ID 无预设');$('tplBody').value=p.body;log('已套用预设：'+p.name+'（点「批量写入模板」生效）');}
async function writeTpl(){const ids=selIds();if(!ids.length)return log('未选择设备');const id=val('tplId'),body=val('tplBody');if(!id||!body)return log('请选择消息 ID 并填写模板');
try{JSON.parse(body);}catch(e){return log('模板不是合法 JSON：'+e.message)}
if(!confirm('批量写入 '+ids.length+' 台的消息 '+id+' 模板？其他模板和配置不会改动。'))return;
try{const j=await api('/api/batch','POST',{action:'template-patch',ids,templates:{[id]:body}});log(j.results);}catch(e){log('失败：'+e.message)}}
async function writeCall(){const ids=selIds();if(!ids.length)return log('未选择设备');const slot=val('callSlot');const cimd=val('cimd'),cirn=val('cirn'),cims=val('cims');
if(+cims>15&&!confirm('录音时长 '+cims+' 秒 >15 秒，可能上报失败。继续？'))return;
const settings={};[slot==='both'?1:+slot].forEach(n=>{settings['cimd'+n]=cimd;settings['cirn'+n]=cirn;settings['cims'+n]=cims;});
try{const j=await api('/api/batch','POST',{action:'settings-write',ids,settings});log(j.results);}catch(e){log('失败：'+e.message)}}
async function confirmReboot(){const ids=selIds();if(!ids.length)return log('未选择设备');if(!confirm('确认重启 '+ids.length+' 台？重启期间设备离线，请勿做其他操作。'))return;
try{const j=await api('/api/batch','POST',{action:'reboot',ids});log(j.results);}catch(e){log('失败：'+e.message)}}
async function writeSettings(){const ids=selIds();if(!ids.length)return log('未选择设备');const settings={};
const map={sCimd1:'cimd1',sCims1:'cims1',sCimd2:'cimd2',sCims2:'cims2',sSqgl:'sqgl',sDaily:'daily_rst'};
Object.entries(map).forEach(([el,key])=>{const v=val(el);if(v!=='')settings[key]=v;});
if(!Object.keys(settings).length)return log('未填写任何设置项');
try{const j=await api('/api/batch','POST',{action:'settings-write',ids,settings});log(j.results);}catch(e){log('失败：'+e.message)}}
async function load(){try{const s=await api('/api/state');DEVS=s.devices;RULES=s.rules;
$('cidr').value=s.config.scanCidr||'192.168.1.0/24';$('duser').value=s.config.deviceUser||'admin';$('dpass').value=s.config.devicePass||'admin';$('wkey').placeholder='默认 key：'+(s.config.defaultWecomKey||'环境变量 WECOM_KEY');
if(!SEL.size)DEVS.forEach(d=>SEL.add(d.id||d.ip));
render();$('hookHint').textContent=location.origin+'/hook/sms?t='+(TOKEN||'<你的口令>')+'  （填到板子 /mgr 的转发配置）';
}catch(e){log('加载失败：'+e.message)}}
function esc(s){return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;');}
function visible(){const q=val('search').toLowerCase(),g=val('groupFilter');return DEVS.filter(d=>{const id=d.id||d.ip;const hay=(d.ip+' '+(d.name||'')+' '+(d.group||'')+' '+(d.SIM1_PHNUM||'')+' '+(d.SIM2_PHNUM||'')).toLowerCase();return (!q||hay.includes(q))&&(!g||(d.group||'auto')===g);});}
function render(){
$('stTotal').textContent=DEVS.length;$('stOn').textContent=DEVS.length;$('stOff').textContent=0;
$('stSim').textContent=DEVS.reduce((n,d)=>n+((d.SIM1_PHNUM||d.sim1)?1:0)+((d.SIM2_PHNUM||d.sim2)?1:0),0);
$('devCount').textContent=DEVS.length;$('simCount').textContent=$('stSim').textContent;
const groups=[...new Set(DEVS.map(d=>d.group||'auto'))],cur=val('groupFilter');$('groupFilter').innerHTML='<option value="">全部分组</option>'+groups.map(g=>'<option value="'+esc(g)+'"'+(cur===g?' selected':'')+'>'+esc(g)+'</option>').join('');
const list=visible();$('cards').innerHTML=list.length?list.map(d=>{const id=d.id||d.ip,n1=d.SIM1_PHNUM||d.sim1||'',n2=d.SIM2_PHNUM||d.sim2||'';const sim=(tag,num,op)=>'<div class="sim"><span class="tag">'+tag+'</span><span class="op">'+esc(op||'')+'</span><span class="num">'+esc(num||'-')+'</span></div>';
return '<div class="device'+(SEL.has(id)?' sel':'')+'"><div class="device-top"><label class="cbx"><input type="checkbox" class="sel" data-id="'+esc(id)+'"'+(SEL.has(id)?' checked':'')+'> 选择</label><span class="status">在线</span></div>'+
'<div class="dname">'+esc(d.name||d.ip)+'</div><div class="dip">'+esc(d.ip)+'</div><div class="dmac">ID '+esc(id)+' · '+esc(d.version||'')+'</div>'+
'<div class="sims">'+(n1?sim('SIM1',n1,d.sta1||d.sim1):'')+(n2?sim('SIM2',n2,d.sta2||d.sim2):'')+'</div>'+
'<div class="dmeta"><span>'+esc(d.group||'auto')+'</span><span>WiFi '+esc(d.wifi||'-')+'</span></div>'+
'<div class="dact" data-id="'+esc(id)+'"><button class="sm ghost" onclick="detail(this.parentNode.dataset.id)">详情</button><button class="sm ghost" onclick="rename(this.parentNode.dataset.id)">改名</button><button class="sm ghost" onclick="setGroup(this.parentNode.dataset.id)">分组</button><button class="sm ghost" onclick="delOne(this.parentNode.dataset.id)">删除</button></div></div>';}).join(''):'<div class="empty"><b>暂无设备</b>点上方「扫描设备」添加</div>';
$('selCount').textContent='已选择 '+SEL.size+' 台';$('selAll').checked=DEVS.length>0&&SEL.size===DEVS.length;}
function selIds(){return [...SEL];}
function toggleSel(id,on){if(on)SEL.add(id);else SEL.delete(id);render();}
function toggleAll(){if($('selAll').checked)DEVS.forEach(d=>SEL.add(d.id||d.ip));else SEL.clear();render();}
async function scan(){try{log('扫描中…');const j=await api('/api/scan','POST',{cidr:val('cidr'),user:val('duser'),pass:val('dpass')});log('发现 '+j.found+' 台，共 '+j.total+' 台');await load();}catch(e){log('扫描失败：'+e.message)}}
async function saveCfg(){try{const b={scanCidr:val('cidr'),deviceUser:val('duser'),devicePass:val('dpass')};if(val('wkey'))b.defaultWecomKey=val('wkey');await api('/api/config','POST',b);log('配置已保存');await load();}catch(e){log('保存失败：'+e.message)}}
async function saveDevices(){try{await api('/api/devices','POST',{devices:DEVS});log('设备已保存');}catch(e){log('失败：'+e.message)}}
async function saveRules(){try{const inputs=[...document.querySelectorAll('[data-r="key"]')];inputs.forEach(inp=>{const id=inp.dataset.id,k=inp.value;RULES[id]=k?{target:'wecom',wecomKey:k}:{target:'none'};});await api('/api/rules','POST',{rules:RULES});log('规则已保存');}catch(e){log('保存失败：'+e.message)}}
function parseForward(){try{return JSON.parse(val('forwardJson')||'{}')}catch(e){throw new Error('转发字段不是合法 JSON：'+e.message)}}
function pointToConsole(){const m=$('method');if(m)m.value='90';const f=$('forwardJson');if(f)f.value=JSON.stringify({LYWEB_API_URL:location.origin+'/hook/sms?t='+(TOKEN||'请填口令')},null,2);log('已填入本控制台地址，点「批量写转发」');}
async function batch(action,preview){const ids=selIds();if(!ids.length)return log('未选择设备');let forward={};try{forward=action==='forward-set'?parseForward():{}}catch(e){return log(e.message)}
if(action==='pwd-admin'||action==='pwd-user'){if(!confirm('确认批量改 '+ids.length+' 台密码？改完原密码立即失效，务必记牢新密码。'))return;}
const body={action,ids,slot:+(val('slot')||1),phone:val('smsPhone'),content:val('smsText'),
wifi_ssid:val('wifiSsid'),wifi_pwd:val('wifiPwd'),sim1:val('sim1'),sim2:val('sim2'),method:val('method'),forward:forward,
pattern:val('pattern'),replacement:val('replacement'),flags:val('flags'),preview:!!preview,
old_pwd:val('oldPwd'),new_pwd:val('newPwd')};
try{log('批量 '+action+' '+ids.length+' 台…');const j=await api('/api/batch','POST',body);
if(action==='template-read'&&j.results&&j.results.length){const r=j.results.find(x=>x.ok&&x.templates);if(r){TPLS=r.templates;loadTpl();log('已读取 '+Object.keys(TPLS).length+' 段模板（显示第 1 台，写入会应用到全部选中设备）');}else log(j.results);}else log(j.results);
}catch(e){log('失败：'+e.message)}}
async function batchGroup(){const ids=selIds();if(!ids.length)return log('未选择设备');const g=val('groupName');DEVS.forEach(d=>{if(ids.includes(d.id||d.ip))d.group=g;});await saveDevices();closeModal();render();}
async function deleteSel(){const ids=selIds();if(!ids.length)return log('未选择设备');if(!confirm('删除 '+ids.length+' 台？只删控制台记录，不影响板子'))return;try{const j=await api('/api/devices/delete','POST',{ids});log('已删除 '+j.removed+' 台');await load();}catch(e){log('失败：'+e.message)}}
async function delOne(id){if(!confirm('删除 '+id+' 的控制台记录？'))return;await api('/api/devices/delete','POST',{ids:[id]});SEL.delete(id);await load();}
async function importDevs(){try{const j=await api('/api/devices/import','POST',{text:val('importText')});log('导入 '+j.added+' 个 IP，共 '+j.total+' 台');await load();}catch(e){log('失败：'+e.message)}}
function exportDevs(){log(JSON.stringify(DEVS,null,2));}
async function rename(id){const d=DEVS.find(x=>(x.id||x.ip)===id);if(!d)return;const v=prompt('设备名称',d.name||d.ip);if(v===null)return;d.name=v;await saveDevices();render();}
async function setGroup(id){const d=DEVS.find(x=>(x.id||x.ip)===id);if(!d)return;const v=prompt('分组',d.group||'');if(v===null)return;d.group=v;await saveDevices();render();}
function openModal(name){const titles={wifi:'批量改 WiFi',ota:'OTA 批量操作',config:'高级 · 正则替换',numbers:'号码与转发规则',manage:'设备清单管理',pwd:'批量改密码',settings:'运行参数 · 来电应答',tplFields:'系统字段参考',basic:'批量设置'};$('mTitle').textContent=titles[name]||'';
let body='',foot='';
if(name==='wifi'){body='<label>新 SSID</label><input id="wifiSsid" style="width:100%"><label>新密码</label><input id="wifiPwd" style="width:100%"><p class="hint" style="margin-top:10px">注意：若改的是板子当前联网的 AP，会导致断连。</p>';foot='<button class="ghost" onclick="closeModal()">取消</button><button onclick="batch(\\'wifi-set\\');closeModal()">批量写入</button>';}
if(name==='ota'){body='<p class="hint">先检查版本，确认后再升级。</p>';foot='<button class="ghost" onclick="closeModal()">取消</button><button class="ghost" onclick="batch(\\'ota-check\\')">检查版本</button><button onclick="batch(\\'ota-upgrade\\')">批量升级</button>';}
if(name==='config'){body='<label>配置正则替换（先预览再写入）</label><div class="row"><input id="pattern" placeholder="正则" style="flex:1"><input id="replacement" placeholder="替换为" style="flex:1"><input id="flags" placeholder="标志" style="width:60px"></div><div class="row"><button class="sm ghost" onclick="batch(\\'config-read\\')">读取配置</button><button class="sm ghost" onclick="batch(\\'config-regex\\',true)">预览</button><button class="sm" onclick="batch(\\'config-regex\\')">替换并写入</button></div><p class="hint" style="margin-top:8px">写入是全量覆盖配置，跨型号有差异，务必先预览。日常改配置请用「转发模板 / 来电应答」等受控入口。</p>';foot='<button class="ghost" onclick="closeModal()">关闭</button>';}
if(name==='basic'){body='<label>SIM1 / SIM2 备注号</label><div class="row"><input id="sim1" placeholder="SIM1" style="width:45%"><input id="sim2" placeholder="SIM2" style="width:45%"></div><button class="sm ghost" onclick="batch(\\'sim-set\\')">批量写 SIM 号</button><hr style="border:0;border-top:1px solid var(--line);margin:16px 0">'+
'<label>转发通道</label><div class="row"><select id="method2" style="flex:1"></select><button class="sm ghost" onclick="setMode(\\'channel\\');closeModal()">去通道页</button></div>'+
'<p class="hint">通道和参数请在「转发通道」Tab 设置。</p>';foot='<button class="ghost" onclick="closeModal()">关闭</button>';
setTimeout(()=>{const s=$('method2');if(s)s.innerHTML=CHANNELS.map(c=>'<option value="'+c.m+'">'+c.m+' · '+c.name+'</option>').join('');},0);}
if(name==='pwd'){body='<p class="hint" style="margin-bottom:10px">改管理密码后当前密码立即失效。若改错，可用「系统配置管理」恢复出厂（勾选保留 WiFi/密码）或联系硬件支持。<b>建议先备份配置。</b></p>'+
'<label>新密码（至少 4 字符）</label><input id="newPwd" type="password" style="width:100%">'+
'<label>旧管理密码（改 admin 密码时必填）</label><input id="oldPwd" type="password" style="width:100%">'+
'<p class="hint" style="margin-top:10px">两张卡共用同一 admin 密码。改用户密码不需要旧密码（出厂 000000）。</p>';
foot='<button class="ghost" onclick="closeModal()">取消</button><button class="ghost" onclick="batch(\\'pwd-user\\');closeModal()">改用户密码</button><button class="danger" onclick="batch(\\'pwd-admin\\');closeModal()">改管理密码</button>';}
if(name==='settings'){body='<p class="hint" style="margin-bottom:10px">只改你填的项，其他运行参数原样保留。点「读取运行参数」看当前值（结果在日志）。</p>'+
'<div class="row"><label style="width:80px">卡1接听</label><select id="sCimd1" style="flex:1"><option value="0">不接听</option><option value="1">自动接听</option><option value="2">接听并录音</option><option value="3">自动挂断</option></select></div>'+
'<div class="row"><label style="width:80px">卡1时长</label><input id="sCims1" placeholder="12 秒" style="flex:1"></div>'+
'<div class="row"><label style="width:80px">卡2接听</label><select id="sCimd2" style="flex:1"><option value="0">不接听</option><option value="1">自动接听</option><option value="2">接听并录音</option><option value="3">自动挂断</option></select></div>'+
'<div class="row"><label style="width:80px">卡2时长</label><input id="sCims2" placeholder="12 秒" style="flex:1"></div>'+
'<div class="row"><label style="width:80px">短信查询</label><input id="sSqgl" placeholder="30 秒，0=关闭" style="flex:1"></div>'+
'<div class="row"><label style="width:80px">定时重启</label><input id="sDaily" placeholder="1 或 0=关闭" style="flex:1"></div>';
foot='<button class="ghost" onclick="closeModal()">取消</button><button class="ghost" onclick="batch(\\'settings-read\\')">读取</button><button onclick="writeSettings();closeModal()">批量写入</button>';}
if(name==='tplFields'){body='<p class="hint">消息模板用 {{字段名}} 引用（注意是双花括号）。常用：</p><table><thead><tr><th>字段</th><th>含义</th></tr></thead><tbody>'+
[['msIsdn','本机卡号'],['phNum','对方号码'],['smsBd','短信内容'],['smsTs','短信时间'],['scName','运营商'],['slot','卡槽 1/2'],['devId','设备 ID'],['ip','设备 IP'],['ssid','WiFi 名'],['telStartTs','来电时间'],['telMediaId','录音 ID'],['telDir','通话方向 0/1']].map(x=>'<tr><td><code>{{'+x[0]+'}}</code></td><td>'+x[1]+'</td></tr>').join('')+
'</tbody></table><p class="hint" style="margin-top:10px">时间格式化：<code>{{smsTs|$ts2yyyymmddhhmmss()}}</code>；JSON 转义：<code>{{smsBd|$jsonEscape()}}</code></p>';foot='<button class="ghost" onclick="closeModal()">关闭</button>';}
if(name==='numbers'){body='<table><thead><tr><th>设备</th><th>SIM1</th><th>SIM2</th><th>企微 key</th></tr></thead><tbody>'+DEVS.map(d=>{const id=d.id||d.ip,r=RULES[id]||{},k=typeof r==='string'?r:(r.wecomKey||'');return '<tr><td>'+esc(d.name||d.ip)+'</td><td>'+esc(d.SIM1_PHNUM||d.sim1||'-')+'</td><td>'+esc(d.SIM2_PHNUM||d.sim2||'-')+'</td><td><input data-r="key" data-id="'+esc(id)+'" value="'+esc(k)+'" style="width:160px"></td></tr>';}).join('')+'</tbody></table>';foot='<button class="ghost" onclick="closeModal()">取消</button><button onclick="saveRules()">保存规则</button>';}
if(name==='manage'){body='<label>批量分组名</label><div class="row"><input id="groupName" placeholder="分组名" style="flex:1"><button class="sm" onclick="batchGroup()">设置分组</button></div><label>导入 IP（每行一个，或逗号分隔）</label><textarea id="importText"></textarea><div class="row"><button class="sm" onclick="importDevs()">导入 IP</button><button class="sm ghost" onclick="exportDevs()">导出清单</button></div>';foot='<button class="ghost" onclick="closeModal()">关闭</button><button class="danger" onclick="deleteSel()">删除选中</button>';}
$('mBody').innerHTML=body;$('mFoot').innerHTML=foot;$('mask').classList.add('on');}
function closeModal(){$('mask').classList.remove('on');}
function detail(id){const d=DEVS.find(x=>(x.id||x.ip)===id);if(!d)return;openModal('numbers');$('mTitle').textContent='设备详情 · '+esc(d.name||d.ip);$('mBody').innerHTML='<p><b>IP：</b>'+esc(d.ip)+'</p><p><b>设备ID：</b>'+esc(d.id||d.ip)+'</p><p><b>版本：</b>'+esc(d.version||'')+'</p><p><b>WiFi：</b>'+esc(d.wifi||'')+'</p><p><b>SIM1：</b>'+esc(d.SIM1_PHNUM||d.sim1||'-')+' '+esc(d.sta1||'')+'</p><p><b>SIM2：</b>'+esc(d.SIM2_PHNUM||d.sim2||'-')+' '+esc(d.sta2||'')+'</p>';$('mFoot').innerHTML='<button class="ghost" onclick="closeModal()">关闭</button>';}
document.addEventListener('change',e=>{if(e.target.classList&&e.target.classList.contains('sel'))toggleSel(e.target.dataset.id,e.target.checked);});
$('search').addEventListener('input',render);$('groupFilter').addEventListener('change',render);
load();
</script></body></html>`;
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}
