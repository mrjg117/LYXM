# 绿邮批量控制台（Worker + KV）

云上 Worker + KV（只用 KV，无 D1/R2）+ NAS 上的轻量 agent。
功能：自动扫设备、批量控制（发短信 / OTA 检查 / OTA 升级）、短信转发企微群。

```
浏览器 ──HTTPS──> Worker(云) ──隧道──> agent(NAS) ──HTTP+Digest──> 绿邮板子
                     │
                     ├─ KV：devices / rules / config / 去重
                     └─ /hook/sms ──> 企微群机器人
```

## 1. 建 KV

```bash
npx wrangler kv namespace create KV
npx wrangler kv namespace create KV --preview
```

把返回的 id / preview_id 填进 `worker/wrangler.toml`。

## 2. 设置 Worker 密钥

```bash
cd worker
npx wrangler secret put ADMIN_TOKEN     # 页面访问口令
npx wrangler secret put AGENT_TOKEN     # 与 agent 一致
npx wrangler secret put HOOK_TOKEN      # 板子上报口令（可与 ADMIN_TOKEN 相同）
npx wrangler secret put WECOM_KEY       # 企微机器人 key，也可在页面填默认 key
npx wrangler deploy
```

部署后打开 `https://<你的worker域名>/`，输入 ADMIN_TOKEN。

## 3. 部署 NAS agent

```bash
cd agent
docker build -t lvyou-agent .
docker run -d --name lvyou-agent --network host \
  -e AGENT_TOKEN=与Worker一致 \
  -e SCAN_CONCURRENCY=32 \
  --restart unless-stopped lvyou-agent
```

`--network host` 必需：agent 要扫局域网内网 IP。

## 4. 隧道暴露 agent

在已有隧道加一条 ingress：

```yaml
ingress:
  - hostname: agent.example.com
    service: http://localhost:8000
  - service: http_status:404
```

把 `worker/wrangler.toml` 的 `AGENT_URL` 改为 `https://agent.example.com`。

> 建议给 agent 域名也挂 Cloudflare Access（Service Token），Worker 侧 `agentCall` 已支持带 `X-Agent-Token`；如需 Access Token，在 `agentCall` 里再加 `CF-Access-Client-Id/Secret` 两个 header。

## 5. 页面操作

1. 填口令 → 设置。
2. 「扫描设备」：填 CIDR（如 `192.168.1.0/24`）和设备用户名/密码（默认 admin/admin），自动扫出绿邮板子并存 KV。
3. 设备列表可改别名/分组；每行填企微 key → 「保存规则」（留空 = 用默认 key）。
4. 勾选设备 → 批量发短信 / 检查 OTA / 批量升级。
5. 页面底部提示的 `/hook/sms?t=...` 就是板子 WEB 接口 v1 的上报地址，填到板子 `/mgr` 的转发配置里。

## 说明

- 企微机器人限流 20 条/分钟；Worker 用 `ctx.waitUntil` 异步发并做了 KV 60 秒去重。
- 短信内容/历史不落库（转发到企微群即留档），KV 只存配置和设备清单。
- 批量并发每批 8 台，避免隧道/板子压力过大。
