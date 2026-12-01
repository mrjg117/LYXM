# LYXM — 绿邮批量控制台（Worker + KV）

云上 Worker + KV（只用 KV，无 D1/R2）+ NAS 上的轻量 agent。

本质是个**批量转发器控制台**：转发到企微群（含语音/录音）、转发模板可编辑、通道/来电应答/设备基础管理批量化。

```
浏览器 ──HTTPS──> Worker(云) ──隧道──> agent(NAS) ──HTTP+Digest──> 绿邮板子
                     │
                     ├─ KV：devices / rules / config / 去重
                     └─ /hook/sms ──> 企微群机器人
```

板子接口从 `lovexme/lvyou_smsweb` 源码提取并真机验证（X31v158 / X31v162 / X32v162）；UI 为独立单文件实现。

## 功能清单

页面分 5 个 Tab：快速短信 / 转发通道 / 语音·来电 / 转发模板 / 基础管理。选中设备卡片后执行，每批 8 台并发。

### 快速短信
- 批量发短信（`/mgr?a=sendsms`，选卡 1/2、目标号、内容）。适合验证码类主动短信。
- 板子短信由 WEB 接口 v1 上报到 `/hook/sms?t=<HOOK_TOKEN>` → Worker 解析 → 企微群；KV 60 秒去重；按设备选企微 key，留空用默认 key / `WECOM_KEY`；规则设 `none` 跳过。企微机器人 20 条/分钟限流需自行分流。

### 转发通道（method 来自真机实测）
| method | 通道 |
|---|---|
| 90 | 自定义 WEB 接口 v1（本控制台） |
| 10 / 11 | 企业微信群 Webhook / **企业微信 + 来电接听录音** |
| 13 / 16 | 钉钉 / 飞书 |
| 21 / 22 | Server酱 Turbo / Server酱 3 |
| 30 / 35 | PushPlus / WxPusher |
| 1 / 8 | Bark / SMTP 邮件 |
| 0 | 开发者模式 |

- 选通道 → 「填入通道字段」生成参数模板 → 填 URL/key → 批量写（`/saveForwardConfig`，字段白名单）。
- 「指向本控制台」自动填 method=90 + 当前 Worker 的 `/hook/sms?t=...`。
- **注意**：method=11 在真机是"企微 + 来电接听录音"，不是钉钉（钉钉是 13）。

### 语音 / 来电
- 批量设置来电应答：接听方式（不接听/自动接听/**接听并录音**/自动挂断）、响铃声数、最大通话时长，卡 1/卡 2 独立。
- 底层字段 `cirn1/2`、`cimd1/2`、`cims1/2`，写前先读回现有值，只覆盖指定字段（跨型号安全）。
- **录音建议 ≤15 秒**，否则可能上报失败。录音以 voice 消息（消息 ID 695）发到企微群，需把通道切到 method=11。
- 板子**不支持语音转文字**（无 ASR）；如需转文字要在 Worker 外接 ASR 服务，属于新增成本。
- TTS 主动外呼能力保留在 agent（`/ctrl?cmd=teldial`），但页面不暴露入口，按需再开。

### 转发模板
- 按消息 ID 编辑 JSON 模板（501 新短信、603 来电、695 录音、100/101/102 上线等）。
- 「套用预设」提供简洁中文模板，只用板子默认系统字段，无需自定义字段。
- 写入用 `template-patch`：**读回 PROPF → 只替换指定 ID 段 → 全量写回**，其他段与型号差异字段原样保留。
- 「系统字段」弹窗列出可用变量：`{{msIsdn}}` 卡号、`{{phNum}}` 对方号、`{{smsBd}}` 短信内容、`{{smsTs}}`、`{{telMediaId}}` 录音 ID 等，支持 `|jsonEscape()`、`|ts2yyyymmddhhmmss()` 等附加函数。

### 基础管理
| 操作 | 说明 |
|---|---|
| 改号码 / 备注 | SIM1/SIM2 备注号；设备别名/分组只动 KV |
| WiFi | `/ap?a=apadd`。**改的正是板子联网 AP 会断连** |
| OTA | 检查版本 / 批量升级（`/ota`） |
| 改密码 | 管理密码 `saveAdminPwd`（需旧密码）/ 用户密码 `saveUserPwd`（出厂 000000）。**改完立即生效，务必先备份** |
| 备份配置 | 只读导出 PROPF 全文（按钮"备份配置"，结果在日志） |
| 重启 | `/mgr?a=devRestart`，带二次确认 |
| 运行参数 | 读/写 devId 策略、主机名、定时重启、来电应答、短信查询间隔、信号刷新周期 |
| 高级：正则替换 | 改 PROPF 全文，**先预览再写入**（全量覆盖，跨型号慎用） |
| 清单 | 导入 IP / 导出 / 删除（只动 KV） |

### 存储与鉴权
- KV 4 个键：`devices`、`rules`、`config`、`sms:<hash>`。无 D1 / R2。
- `ADMIN_TOKEN`（页面）、`AGENT_TOKEN`（Worker→agent）、`HOOK_TOKEN`（板子上报）三套独立口令。
- agent 只接受内网 IP，防 SSRF；转发字段白名单；模板/设置都有字段白名单和值校验。

## 安全须知（真机实测）

板子本身的安全现状：
- `/mgr` 全部 `a=` 接口：Digest 认证（也接受 Basic `admin:admin`）。**默认密码必须改。**
- `/ota?a=*`、`/ap`、`/ctrl?cmd=teldial`、`/saveForwardConfig`：**无鉴权（裸奔）**。能访问板子 IP 的人无需密码即可查版本、触发升级、改 WiFi、拨号、改转发。
- 改默认密码只保护 `/mgr`，**保护不了上述裸奔端点**。

因此：
1. **隧道只映射 agent 的 hostname，绝不映射板子 IP/域名。**
2. agent 域名挂 **Cloudflare Access + Service Token**（只放 Service Token 规则，不放邮箱规则）：外部访问 403，只有带 token 的 Worker 能调。
3. Worker 侧已支持 `ACCESS_CLIENT_ID` / `ACCESS_CLIENT_SECRET` 两个 secret，`agentCall` 自动带 `CF-Access-Client-Id/Secret` 头。
4. 裸奔端点只能从内网 agent 侧访问，靠 agent token + IP 白名单约束；不要把板子暴露到公网。
5. 密码/网络改错可能把自己锁在外面：`/mgr?a=profMgr` 可恢复出厂，勾选"隐藏并保持"可保留 WiFi/密码。

## 1. 建 KV

```bash
npx wrangler kv namespace create KV
npx wrangler kv namespace create KV --preview
```
把返回的 id / preview_id 填进 `worker/wrangler.toml`。

## 2. 设置 Worker 密钥

```bash
cd worker
npx wrangler secret put ADMIN_TOKEN        # 页面访问口令
npx wrangler secret put AGENT_TOKEN        # 与 agent 一致
npx wrangler secret put HOOK_TOKEN         # 板子上报口令
npx wrangler secret put WECOM_KEY          # 企微机器人 key，也可页面填默认 key
npx wrangler secret put ACCESS_CLIENT_ID   # Cloudflare Access Service Token
npx wrangler secret put ACCESS_CLIENT_SECRET
npx wrangler deploy
```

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

## 4. 隧道 + Access

隧道 ingress 只映射一条：
```yaml
ingress:
  - hostname: agent.example.com
    service: http://localhost:8000
  - service: http_status:404
```
`AGENT_URL` 改为 `https://agent.example.com`。

Zero Trust → Access → Applications → 新建 Self-hosted（hostname 同上）→ Policies 只加一条 Allow / Service Token（你的 token），**不要加邮箱规则**。这样浏览器和扫描器全部 403，只有 Worker 能进。

## 5. 页面操作

1. 填口令 → 设置。
2. 「扫描设备」填 CIDR + 用户名/密码（默认 admin/admin），自动扫板子存 KV；也可导入 IP。
3. 勾选设备卡片 → 切到对应 Tab 操作。
4. 首次使用：转企微 → 「转发通道」选 method=11 或 10 → 填企微 webhook key → 批量写；「转发模板」套用简洁预设 → 批量写入；「语音·来电」设接听并录音 + 时长 ≤15。
5. 设备级企微 key 在「改号码 / 备注」弹窗里填（留空用默认 key）。

## 6. 本地测试

```bash
python -m venv .venv && .venv/Scripts/pip install httpx fastapi uvicorn
.venv/Scripts/python tests/test_agent.py   # 25 项：扫描/鉴权/全部批量命令/新动作/SSRF
node tests/test_worker.mjs                 # 10 项：页面/API/转发/去重/规则清理
```

## 已知边界
- 不存短信/来电历史，无搜索；录音只在企微群里留档，不落库。
- 转发规则是设备级，不是卡级；无 Telegram/钉钉直发（钉钉通过板子 method=13 配置）。
- 无定时轮询/心跳/OTA 定时任务。
- 语音转文字需外接 ASR（板子不支持，本项目未接）。
- TTS 外呼能力在 agent 保留，页面未放入口。
- 型号差异：X31v158 33 字段 / X31v162、X32v162 36 字段（多 `schrd`/`copc`/`qcsq`）；占位符大小写不同。受控 patch 入口只改指定字段，不会碰差异字段；全量正则替换需自行核对型号。
