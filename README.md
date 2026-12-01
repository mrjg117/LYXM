# LYXM — 绿邮批量控制台（Worker + KV）

云上 Worker + KV（只用 KV，无 D1/R2）+ NAS 上的轻量 agent。
功能：自动扫设备、批量发短信 / 拨号 / 改 WiFi / 改 SIM 号 / 改转发配置 / 正则改配置文件 / OTA、短信转发企微群。

页面结构参考 `lovexme/lvyou_smsweb`：顶栏 + 统计卡 + 消息面板 + 工具栏 + 设备卡片网格 + 弹窗操作。板子接口也从该项目源码提取，UI 为独立的单文件实现。

```
浏览器 ──HTTPS──> Worker(云) ──隧道──> agent(NAS) ──HTTP+Digest──> 绿邮板子
                     │
                     ├─ KV：devices / rules / config / 去重
                     └─ /hook/sms ──> 企微群机器人
```

## 功能清单

### 批量管理（选中设备后执行，每批 8 台并发）

| 操作 | 板子接口 | 说明 |
|---|---|---|
| 批量发短信 | `/mgr?a=sendsms` | 选卡 1/2、目标号、内容 |
| 批量 TTS 拨号 | `/ctrl?cmd=teldial` | agent 自动读板子 TOKEN，支持时长/播报次数/间隔 |
| 批量改 WiFi | `/ap?a=apadd` | SSID + 密码。**注意：改的正是板子联网用的 AP 时会断连** |
| 批量改 SIM 号 | `/mgr?a=updatePhnum` | 写 SIM1/SIM2 备注号 |
| 批量写转发配置 | `/saveForwardConfig` | 支持 method 90（本控制台 WEB 接口）、10/11/16（企微/钉钉/飞书）、21/22（Server酱）、30（PushPlus）、35（WxPusher）、1（Bark）、8（SMTP）、0（关闭）等；字段走白名单 |
| 一键指向本控制台 | 同上 | 自动填 method=90 + 当前 Worker 的 `/hook/sms?t=...` |
| 批量读配置 | `/mgr?a=getHtmlData_propfMgr` | 读 `PROPF_1_1_1` |
| 批量正则替换配置 | 读 + `/mgr?a=updateProf` | 支持 `i/m/s/x` 标志；**先「预览」再写入**，写入是全量覆盖 |
| 批量检查 OTA / 批量升级 | `/ota` | 查新版本、在线升级 |
| 批量状态 | `/mgr` | 返回原始状态 |
| 批量分组 / 导入 IP / 导出 / 删除 | 仅 KV | 只动控制台记录，不影响板子 |

### 短信转发

- 板子 WEB 接口 v1 指向 `/hook/sms?t=<HOOK_TOKEN>`，Worker 解析后转企微群。
- 按设备选企微 key，留空用默认 key / `WECOM_KEY`；规则设 `none` 可跳过。
- KV 60 秒去重（设备 ID + 号码 + 内容），异步发送，内容截 4000 字。
- 企微机器人限流 20 条/分钟，多板高频时需自行分流。

### 存储与鉴权

- KV 4 个键：`devices`、`rules`、`config`、`sms:<hash>`。无 D1 / R2。
- `ADMIN_TOKEN`（页面）、`AGENT_TOKEN`（Worker→agent）、`HOOK_TOKEN`（板子上报）三套独立口令。
- agent 只接受内网 IP，防 SSRF；转发字段白名单，防止任意参数透传板子。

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

> 建议给 agent 域名也挂 Cloudflare Access（Service Token）。Worker 侧 `agentCall` 目前只带 `X-Agent-Token`；如需 Access Token，在 `agentCall` 里补 `CF-Access-Client-Id/Secret` 两个 header。

## 5. 页面操作

1. 填口令 → 设置。
2. 「扫描设备」：填 CIDR（如 `192.168.1.0/24`）和设备用户名/密码（默认 admin/admin），自动扫出绿邮板子并存 KV。也可直接「导入 IP」。
3. 设备列表可改别名/分组；每行填企微 key → 「保存规则」（留空 = 用默认 key）。
4. 勾选设备 → 用「批量发短信 / OTA / 批量设置」里的各项操作。
5. 「一键指向本控制台」→ 批量写转发，之后板子短信经 Worker 进企微群。

## 6. 本地测试

无需真板子、无需 Cloudflare 账号，mock 板子 + mock 隧道即可跑通全部逻辑：

```bash
python -m venv .venv && .venv/Scripts/pip install httpx fastapi uvicorn
.venv/Scripts/python tests/test_agent.py   # 16 项：扫描/鉴权/全部批量命令/SSRF
node tests/test_worker.mjs                 # 10 项：页面/API/转发/去重/规则清理
```

首次修改代码后建议先跑这两条。

## 已知边界

- 不存短信/来电历史，无搜索、导出、备份。
- 转发规则是设备级，不是卡级；无 Telegram/钉钉直发（钉钉等通过板子转发方法配置）。
- 无定时轮询/心跳/OTA 定时任务；无批量改板子管理密码。
- 配置正则替换是全量覆盖，务必先预览；改 WiFi 有断连风险。
