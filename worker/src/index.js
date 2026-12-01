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
                    "profile", "tts", "duration", "tts_times", "tts_pause", "after_action"];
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

// ---------------- 页面 ----------------
function htmlPage() {
  const html = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>绿邮批量控制台</title>
<style>
:root{color-scheme:dark;--bg:#0f1115;--card:#171a21;--line:#282d38;--fg:#e6e9ef;--mut:#8b93a7;--acc:#4f8cff;--ok:#3fb950;--err:#f85149}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:20px}h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mut);font-size:12px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:14px}
.card h2{font-size:14px;margin:0 0 12px;color:var(--mut);font-weight:600}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px}
input,select,textarea{background:#0b0d12;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:8px 10px;font-size:13px}
input[type=text]{min-width:120px}input.grow{flex:1}textarea{width:100%;min-height:56px;resize:vertical;font:12px/1.5 ui-monospace,monospace}
button{background:var(--acc);color:#fff;border:0;border-radius:6px;padding:8px 14px;font-size:13px;cursor:pointer}
button.ghost{background:#232834;color:var(--fg)}button.danger{background:var(--err)}button:disabled{opacity:.5;cursor:not-allowed}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line)}th{color:var(--mut);font-weight:500}
.log{white-space:pre-wrap;font:12px/1.5 ui-monospace,monospace;color:var(--mut);max-height:260px;overflow:auto}
.hint{font-size:12px;color:var(--mut);margin-top:6px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:12px}
.box{border:1px solid var(--line);border-radius:8px;padding:12px}.box h3{font-size:13px;margin:0 0 10px;color:var(--fg)}
</style></head><body><div class="wrap">
<h1>绿邮批量控制台</h1><div class="sub">云上 Worker + KV · 批量控制经 NAS 隧道 · 短信转发企微群</div>

<div class="card"><h2>口令</h2><div class="row">
<input type="password" id="token" placeholder="管理口令" style="width:180px">
<button onclick="saveToken()">设置</button></div></div>

<div class="card"><h2>扫描 / 配置</h2>
<div class="row"><input id="cidr" placeholder="192.168.1.0/24" style="width:150px">
<input id="duser" placeholder="设备用户 admin" style="width:140px">
<input id="dpass" placeholder="设备密码 admin" style="width:140px">
<button onclick="scan()">扫描设备</button></div>
<div class="row"><input id="wkey" class="grow" placeholder="默认企微机器人 key（留空用环境变量 WECOM_KEY）">
<button onclick="saveCfg()">保存配置</button></div>
<div class="hint" id="hookHint"></div></div>

<div class="card"><h2>设备列表</h2>
<table><thead><tr><th></th><th>IP</th><th>名称</th><th>分组</th><th>设备ID</th><th>卡1</th><th>卡2</th><th>企微key</th></tr></thead>
<tbody id="devBody"></tbody></table>
<div class="row" style="margin-top:10px"><input id="smsPhone" placeholder="短信目标号" style="width:130px">
<input id="smsText" class="grow" placeholder="短信内容">
<select id="slot"><option value="1">卡1</option><option value="2">卡2</option></select>
<button onclick="batch('sms')">批量发短信</button>
<button class="ghost" onclick="batch('ota-check')">检查OTA</button>
<button class="ghost" onclick="batch('ota-upgrade')">批量升级</button>
<button class="ghost" onclick="batch('status')">批量状态</button>
<button class="ghost" onclick="saveRules()">保存规则</button></div></div>

<div class="card"><h2>批量设置</h2><div class="grid">
<div class="box"><h3>WiFi</h3>
<div class="row"><input id="wifiSsid" placeholder="新 SSID" style="width:150px"><input id="wifiPwd" placeholder="新密码" style="width:150px"></div>
<button onclick="batch('wifi-set')">批量改 WiFi</button></div>

<div class="box"><h3>SIM 备注号</h3>
<div class="row"><input id="sim1" placeholder="SIM1 号" style="width:130px"><input id="sim2" placeholder="SIM2 号" style="width:130px"></div>
<button onclick="batch('sim-set')">批量改 SIM 号</button></div>

<div class="box"><h3>转发配置</h3>
<div class="row"><select id="method">
<option value="90">90 = 本控制台 WEB 接口</option>
<option value="10">10 = 企业微信机器人</option>
<option value="11">11 = 钉钉</option>
<option value="16">16 = 飞书</option>
<option value="21">21 = Server酱 Turbo</option>
<option value="22">22 = Server酱 3</option>
<option value="30">30 = PushPlus</option>
<option value="35">35 = WxPusher</option>
<option value="1">1 = Bark</option>
<option value="8">8 = SMTP 邮件</option>
<option value="0">0 = 关闭转发</option>
</select><button class="ghost" onclick="pointToConsole()">一键指向本控制台</button></div>
<textarea id="forwardJson" placeholder='{"WDF_CWH_URL1":"https://..."}'></textarea>
<button onclick="batch('forward-set')">批量写转发</button></div>

<div class="box"><h3>配置正则替换</h3>
<div class="row"><input id="pattern" placeholder="正则，如 OLD_HOST" style="width:150px"><input id="replacement" placeholder="替换为" style="width:130px"><input id="flags" placeholder="标志 ims" style="width:70px"></div>
<div class="row"><button class="ghost" onclick="batch('config-read')">读取配置</button>
<button class="ghost" onclick="batch('config-regex',true)">预览</button>
<button onclick="batch('config-regex')">批量替换并写入</button></div></div>

<div class="box"><h3>TTS 拨号</h3>
<div class="row"><input id="ttsPhone" placeholder="目标号" style="width:120px"><input id="ttsText" class="grow" placeholder="播报内容"></div>
<div class="row"><input id="ttsDur" placeholder="时长 175" style="width:90px"><input id="ttsTimes" placeholder="次数 2" style="width:80px"><input id="ttsPause" placeholder="间隔 1" style="width:80px"><input id="ttsAfter" placeholder="after 1" style="width:80px"></div>
<button class="danger" onclick="batch('dial')">批量拨号</button></div>

<div class="box"><h3>设备清单管理</h3>
<div class="row"><input id="groupName" placeholder="批量分组名" style="width:140px"><button onclick="batchGroup()">设置分组</button></div>
<div class="row"><textarea id="importText" placeholder="每行一个 IP，或逗号分隔"></textarea></div>
<div class="row"><button onclick="importDevs()">导入 IP</button><button class="ghost" onclick="exportDevs()">导出清单</button><button class="danger" onclick="deleteSel()">删除选中</button></div></div>
</div></div>

<div class="card"><h2>结果 / 日志</h2><div class="log" id="log">就绪</div></div>
</div>
<script>
const $=id=>document.getElementById(id);
let TOKEN=localStorage.getItem('lc_token')||'';
$('token').value=TOKEN;
function saveToken(){TOKEN=$('token').value;localStorage.setItem('lc_token',TOKEN);log('口令已设置');load();}
async function api(path,method='GET',body){const r=await fetch(path,{method,headers:{'Content-Type':'application/json','X-Admin-Token':TOKEN},body:body?JSON.stringify(body):undefined});const j=await r.json();if(!r.ok||j.ok===false)throw new Error(j.error||('HTTP '+r.status));return j;}
function log(s){$('log').textContent+=(typeof s==='string'?s:JSON.stringify(s,null,1))+'\n';$('log').scrollTop=1e9;}
let DEVS=[],RULES={};
async function load(){try{const s=await api('/api/state');DEVS=s.devices;RULES=s.rules;$('cidr').value=s.config.scanCidr||'192.168.1.0/24';$('duser').value=s.config.deviceUser||'admin';$('dpass').value=s.config.devicePass||'admin';$('wkey').placeholder='默认 key：'+(s.config.defaultWecomKey||'环境变量 WECOM_KEY');render();$('hookHint').textContent='板子 WEB 接口 v1 地址：'+location.origin+'/hook/sms?t='+(TOKEN||'<你的口令>')+'  （在板子 /mgr 里填）';}catch(e){log('加载失败：'+e.message)}}
function render(){$('devBody').innerHTML=DEVS.map((d,i)=>{const r=RULES[d.id||d.ip]||{};const k=typeof r==='string'?r:(r.wecomKey||'');return '<tr><td><input type="checkbox" class="sel" data-i="'+i+'" checked></td>'+
'<td>'+d.ip+'</td><td><input data-f="name" data-i="'+i+'" value="'+(d.name||'')+'" style="width:100px"></td>'+
'<td><input data-f="group" data-i="'+i+'" value="'+(d.group||'')+'" style="width:80px"></td>'+
'<td>'+(d.id||d.ip)+'</td><td>'+(d.SIM1_PHNUM||d.sim1||'')+'</td><td>'+(d.SIM2_PHNUM||d.sim2||'')+'</td>'+
'<td><input data-r="key" data-i="'+i+'" value="'+k+'" style="width:120px"></td></tr>';}).join('');}
function selIds(){return [...document.querySelectorAll('.sel:checked')].map(x=>DEVS[+x.dataset.i].id||DEVS[+x.dataset.i].ip);}
async function scan(){try{log('扫描中…');const j=await api('/api/scan','POST',{cidr:$('cidr').value,user:$('duser').value,pass:$('dpass').value});log('发现 '+j.found+' 台，共 '+j.total+' 台');await load();}catch(e){log('扫描失败：'+e.message)}}
async function saveCfg(){try{const b={scanCidr:$('cidr').value,deviceUser:$('duser').value,devicePass:$('dpass').value};if($('wkey').value)b.defaultWecomKey=$('wkey').value;await api('/api/config','POST',b);log('配置已保存');await load();}catch(e){log('保存失败：'+e.message)}}
async function saveRules(){try{const ids=[...document.querySelectorAll('[data-r="key"]')];ids.forEach(inp=>{const d=DEVS[+inp.dataset.i];const k=inp.value;RULES[d.id||d.ip]=k?{target:'wecom',wecomKey:k}:{target:'none'};});await api('/api/rules','POST',{rules:RULES});log('规则已保存');}catch(e){log('保存失败：'+e.message)}}
async function saveDevices(){try{await api('/api/devices','POST',{devices:DEVS});log('设备已保存');}catch(e){log('失败：'+e.message)}}
function parseForward(){try{return JSON.parse($('forwardJson').value||'{}')}catch(e){throw new Error('转发字段不是合法 JSON：'+e.message)}}
function pointToConsole(){$('method').value='90';$('forwardJson').value=JSON.stringify({LYWEB_API_URL:location.origin+'/hook/sms?t='+(TOKEN||'请填口令')},null,2);log('已填入本控制台地址，勾选设备后点「批量写转发」');}
async function batch(action,preview){const ids=selIds();if(!ids.length)return log('未选择设备');
let forward={};try{forward=action==='forward-set'?parseForward():{}}catch(e){return log(e.message)}
const body={action,ids,slot:+$('slot').value,
phone:action==='dial'?$('ttsPhone').value:$('smsPhone').value,content:$('smsText').value,
wifi_ssid:$('wifiSsid').value,wifi_pwd:$('wifiPwd').value,
sim1:$('sim1').value,sim2:$('sim2').value,
method:$('method').value,forward:forward,
pattern:$('pattern').value,replacement:$('replacement').value,flags:$('flags').value,preview:!!preview,
tts:$('ttsText').value,duration:+$('ttsDur').value||175,tts_times:+$('ttsTimes').value||0,
tts_pause:+$('ttsPause').value||0,after_action:+$('ttsAfter').value||0};
try{log('批量 '+action+' '+ids.length+' 台…');const j=await api('/api/batch','POST',body);log(j.results);}catch(e){log('失败：'+e.message)}}
async function batchGroup(){const ids=selIds();if(!ids.length)return log('未选择设备');DEVS.forEach(d=>{if(ids.includes(d.id||d.ip))d.group=$('groupName').value;});await saveDevices();render();}
async function deleteSel(){const ids=selIds();if(!ids.length)return log('未选择设备');if(!confirm('删除 '+ids.length+' 台？只删控制台记录，不影响板子'))return;try{const j=await api('/api/devices/delete','POST',{ids});log('已删除 '+j.removed+' 台');await load();}catch(e){log('失败：'+e.message)}}
async function importDevs(){try{const j=await api('/api/devices/import','POST',{text:$('importText').value});log('导入 '+j.added+' 个 IP，共 '+j.total+' 台');await load();}catch(e){log('失败：'+e.message)}}
function exportDevs(){log(JSON.stringify(DEVS,null,2));}
document.addEventListener('change',e=>{const t=e.target;if(t.dataset.f){const d=DEVS[+t.dataset.i];d[t.dataset.f]=t.value;saveDevices();}});
load();
</script></body></html>`;
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}
