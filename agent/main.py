# lvyou-console agent — 跑在 NAS 上，经隧道只暴露 HTTPS 给云 Worker
# 职责：1) 扫描局域网绿邮板子  2) 代理批量命令（处理 Digest 认证）
# Worker 不碰内网 IP、不碰 Digest/MD5。
import ipaddress
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI()

AGENT_TOKEN = os.environ.get("AGENT_TOKEN", "")
TIMEOUT = float(os.environ.get("TIMEOUT", "3"))
CONCURRENCY = int(os.environ.get("SCAN_CONCURRENCY", "32"))

_client = httpx.Client(timeout=TIMEOUT)

REALM = "asyncesp"  # 绿邮板子 /mgr 的 Digest realm

# /saveForwardConfig 字段白名单，避免把任意参数透传给板子
FORWARD_KEYS = {
    "method", "forwardUrl", "notifyUrl",
    "BARK_DEVICE_KEY0", "BARK_DEVICE_KEY1", "BARK_DEVICE_KEY2",
    "SMTP_PROVIDER", "SMTP_SERVER", "SMTP_PORT", "SMTP_ACCOUNT",
    "SMTP_PASSWORD", "SMTP_FROM_EMAIL", "SMTP_TO_EMAIL", "SMTP_ENCRYPTION",
    "WDF_CWH_URL1", "WDF_CWH_URL2", "WDF_CWH_URL3",
    "WDF_SIGN_KEY1", "WDF_SIGN_KEY2", "WDF_SIGN_KEY3",
    "SCT_SEND_KEY", "SC3_URL",
    "PPToken", "PPChannel", "PPWebhook", "PPFriends", "PPGroupId",
    "WPappToken", "WPUID", "WPTopicId", "LYWEB_API_URL",
}


def check_token(x_agent_token: Optional[str] = Header(None)):
    if AGENT_TOKEN and x_agent_token != AGENT_TOKEN:
        raise HTTPException(401, "bad agent token")


def require_private(ip: str) -> None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, "非法 IP")
    if not addr.is_private:
        raise HTTPException(400, "仅允许内网 IP")


def probe(ip: str, user: str, pw: str) -> Optional[dict]:
    """探测单 IP 是否为绿邮板子；是则返回状态，否则 None。"""
    url = f"http://{ip}/mgr"
    try:
        r = _client.get(url)
        if r.status_code != 401 or "Digest" not in r.headers.get("www-authenticate", ""):
            return None
        if f'realm="{REALM}"' not in r.headers.get("www-authenticate", ""):
            return None
        r2 = _client.get(url, auth=httpx.DigestAuth(user, pw))
        if r2.status_code != 200:
            return None
        keys = ["DEV_ID", "DEV_VER", "SIM1_PHNUM", "SIM2_PHNUM", "SIM1_OP",
                "SIM2_OP", "SIM1_STA", "SIM2_STA", "WIFI_NAME"]
        body = "keys=" + json.dumps({"keys": keys}, ensure_ascii=False)
        r3 = _client.post(
            url,
            params={"a": "getHtmlData_index"},
            auth=httpx.DigestAuth(user, pw),
            content=body.encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        data = {}
        if r3.status_code == 200:
            try:
                j = r3.json()
                if isinstance(j, dict) and j.get("success"):
                    data = j.get("data", {}) or {}
            except Exception:
                pass
        return {
            "ip": ip,
            "id": data.get("DEV_ID") or ip,
            "name": ip,
            "version": data.get("DEV_VER", ""),
            "SIM1_PHNUM": data.get("SIM1_PHNUM", ""),
            "SIM2_PHNUM": data.get("SIM2_PHNUM", ""),
            "sim1": data.get("SIM1_OP", ""),
            "sim2": data.get("SIM2_OP", ""),
            "sta1": data.get("SIM1_STA", ""),
            "sta2": data.get("SIM2_STA", ""),
            "wifi": data.get("WIFI_NAME", ""),
        }
    except Exception:
        return None


def fetch_device_token(ip: str, user: str, pw: str) -> str:
    """板子 /ctrl 拨号接口用的 token。"""
    body = b"keys=%7B%22keys%22%3A%5B%22TOKEN%22%5D%7D"
    r = _client.post(
        f"http://{ip}/mgr",
        params={"a": "getHtmlData_passwdMgr"},
        content=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        auth=httpx.DigestAuth(user, pw),
        timeout=TIMEOUT + 5,
    )
    r.raise_for_status()
    payload = r.json()
    token = (payload.get("data", {}) or {}).get("TOKEN", "") or ""
    return re.sub(r"<[^>]+>", "", str(token)).strip()


def read_profile(ip: str, user: str, pw: str) -> str:
    body = "keys=" + json.dumps({"keys": ["PROPF_1_1_1"]}, ensure_ascii=False)
    r = _client.post(
        f"http://{ip}/mgr",
        params={"a": "getHtmlData_propfMgr"},
        auth=httpx.DigestAuth(user, pw),
        content=body.encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=TIMEOUT + 5,
    )
    r.raise_for_status()
    payload = r.json()
    if isinstance(payload, dict) and payload.get("success"):
        data = payload.get("data", {}) or {}
        v = data.get("PROPF", "")
        return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return ""


def write_profile(ip: str, user: str, pw: str, content: str) -> bool:
    r = _client.post(
        f"http://{ip}/mgr",
        params={"a": "updateProf"},
        data={"hiddenWifi": "1", "hiddenAdminPwd": "1", "hiddenUserPwd": "1", "propf": content},
        auth=httpx.DigestAuth(user, pw),
        timeout=TIMEOUT + 10,
    )
    return r.status_code == 200


class ScanReq(BaseModel):
    cidr: str = "192.168.1.0/24"
    user: str = "admin"
    pw: str = "admin"


@app.post("/scan")
def scan(req: ScanReq, x_agent_token: Optional[str] = Header(None)):
    check_token(x_agent_token)
    net = ipaddress.ip_network(req.cidr, strict=False)
    hosts = [str(h) for h in net.hosts()]
    found = []
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
        futs = {ex.submit(probe, ip, req.user, req.pw): ip for ip in hosts}
        for f in as_completed(futs):
            r = f.result()
            if r:
                found.append(r)
    found.sort(key=lambda d: tuple(int(x) for x in d["ip"].split(".")))
    return {"ok": True, "devices": found}


class CmdReq(BaseModel):
    ip: str
    user: str = "admin"
    password: str = "admin"  # Worker 传 password（Python 保留字不能用 pass）
    slot: int = 1
    phone: str = ""
    content: str = ""
    # 批量设置
    wifi_ssid: str = ""
    wifi_pwd: str = ""
    sim1: str = ""
    sim2: str = ""
    method: str = ""
    forward: dict = {}
    # 配置正则替换
    pattern: str = ""
    replacement: str = ""
    flags: str = ""
    preview: bool = False
    profile: str = ""
    # 拨号 TTS
    tts: str = ""
    duration: int = 175
    tts_times: int = 2
    tts_pause: int = 1
    after_action: int = 1
    # 密码
    old_pwd: str = ""
    new_pwd: str = ""
    # 来电应答 / 运行参数
    settings: dict = {}
    # 消息模板 patch
    templates: dict = {}


@app.post("/cmd/{action}")
def cmd(action: str, req: CmdReq, x_agent_token: Optional[str] = Header(None)):
    check_token(x_agent_token)
    require_private(req.ip)
    auth = httpx.DigestAuth(req.user, req.password)
    ip = req.ip

    try:
        # ---------- 短信 ----------
        if action == "sms":
            if not req.phone or not req.content:
                raise HTTPException(400, "缺少 phone/content")
            r = _client.get(
                f"http://{ip}/mgr",
                params={"a": "sendsms", "sid": str(req.slot), "phone": req.phone, "content": req.content},
                auth=auth,
                timeout=TIMEOUT + 5,
            )
            j = r.json() if r.status_code == 200 else {}
            return {"ok": r.status_code == 200 and bool(j.get("success")), "raw": j}

        # ---------- TTS 拨号 ----------
        if action == "dial":
            if not req.phone:
                raise HTTPException(400, "缺少 phone")
            token = fetch_device_token(ip, req.user, req.password)
            if not token:
                return {"ok": False, "error": "设备未返回 TOKEN"}
            params = {
                "token": token, "cmd": "teldial",
                "p1": str(req.slot if req.slot in (1, 2) else 1),
                "p2": req.phone,
                "p3": str(max(10, int(req.duration or 175))),
                "p4": (req.tts or "").strip(),
                "p5": str(max(0, int(req.tts_times or 0))),
                "p6": str(max(0, int(req.tts_pause or 0))),
                "p7": str(int(req.after_action or 0)),
            }
            r = _client.get(f"http://{ip}/ctrl", params=params, timeout=TIMEOUT + 8)
            payload = _safe_json(r)
            code = payload.get("code", 0) if isinstance(payload, dict) else -1
            return {"ok": r.status_code == 200 and code == 0, "raw": payload}

        # ---------- WiFi ----------
        if action == "wifi-set":
            if not req.wifi_ssid:
                raise HTTPException(400, "缺少 wifi_ssid")
            r = _client.get(
                f"http://{ip}/ap",
                params={"a": "apadd", "ssid": req.wifi_ssid, "pwd": req.wifi_pwd},
                auth=auth,
                timeout=TIMEOUT + 5,
            )
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        # ---------- SIM 号 ----------
        if action == "sim-set":
            r = _client.post(
                f"http://{ip}/mgr",
                params={"a": "updatePhnum"},
                data={"sim1Phnum": req.sim1, "sim2Phnum": req.sim2},
                auth=auth,
                timeout=TIMEOUT + 5,
            )
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        # ---------- 转发配置 ----------
        if action == "forward-set":
            form = {k: str(v) for k, v in (req.forward or {}).items() if k in FORWARD_KEYS}
            if req.method:
                form["method"] = str(req.method)
            if not form.get("method"):
                raise HTTPException(400, "缺少 method")
            r = _client.post(f"http://{ip}/saveForwardConfig", data=form, auth=auth, timeout=TIMEOUT + 5)
            return {"ok": r.status_code == 200, "status": r.status_code, "raw": _safe_json(r)}

        # ---------- 配置文件 ----------
        if action == "config-read":
            return {"ok": True, "profile": read_profile(ip, req.user, req.password)}

        if action == "config-write":
            if not req.profile:
                raise HTTPException(400, "缺少 profile")
            return {"ok": write_profile(ip, req.user, req.password, req.profile)}

        if action == "config-regex":
            if not req.pattern:
                raise HTTPException(400, "缺少 pattern")
            if len(req.pattern) > 500 or len(req.replacement) > 5000:
                raise HTTPException(400, "pattern/replacement 过长")
            flags = 0
            for ch in (req.flags or ""):
                flags |= {"i": re.I, "m": re.M, "s": re.S, "x": re.X}.get(ch, 0)
            before = read_profile(ip, req.user, req.password)
            after, n = re.subn(req.pattern, req.replacement, before, flags=flags)
            result = {
                "ok": True, "replaced": n, "before_len": len(before), "after_len": len(after),
                "before": before if req.preview else before[:200],
                "after": after if req.preview else after[:200],
            }
            if not req.preview and n:
                result["written"] = write_profile(ip, req.user, req.password, after)
                result["ok"] = bool(result["written"])
            return result

        # ---------- OTA / 状态 ----------
        if action == "ota-check":
            r = _client.get(f"http://{ip}/ota", params={"a": "chkNewVer"}, auth=auth)
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        if action == "ota-upgrade":
            r = _client.get(f"http://{ip}/ota", params={"a": "updOtaOnline"}, auth=auth)
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        if action == "status":
            r = _client.get(f"http://{ip}/mgr", auth=auth)
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        # ---------- 重启 ----------
        if action == "reboot":
            r = _client.get(
                f"http://{ip}/mgr",
                params={"a": "devRestart"},
                auth=auth, timeout=TIMEOUT + 5,
            )
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        # ---------- 改密码 ----------
        if action == "pwd-admin":
            if not req.new_pwd or len(req.new_pwd) < 4:
                raise HTTPException(400, "新管理密码至少 4 字符")
            r = _client.post(
                f"http://{ip}/mgr",
                params={"a": "saveAdminPwd"},
                data={"oldadminpwd": req.old_pwd,
                      "newadminpwd1": req.new_pwd, "newadminpwd2": req.new_pwd},
                auth=auth, timeout=TIMEOUT + 5,
            )
            # 改成功后当前会话密码失效，返回明确提示
            return {"ok": r.status_code == 200, "raw": _safe_json(r),
                    "note": "若成功，请用新密码重新扫描/操作"}

        if action == "pwd-user":
            if not req.new_pwd or len(req.new_pwd) < 4:
                raise HTTPException(400, "新用户密码至少 4 字符")
            r = _client.post(
                f"http://{ip}/mgr",
                params={"a": "saveUserPwd"},
                data={"userpwd": req.new_pwd},
                auth=auth, timeout=TIMEOUT + 5,
            )
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        # ---------- 配置备份（只读导出） ----------
        if action == "backup":
            profile = read_profile(ip, req.user, req.password)
            return {"ok": bool(profile), "profile": profile,
                    "length": len(profile), "ip": ip}

        # ---------- 运行参数（来电应答/时长/响铃等）读改写 ----------
        if action == "settings-read":
            keys = ["devId_stra", "devName_stra", "daily_rst", "daily_rst_iv",
                    "cirn1", "cims1", "cimd1", "cirn2", "cims2", "cimd2",
                    "sqgl", "qcsq"]
            body = "keys=" + json.dumps({"keys": keys}, ensure_ascii=False)
            r = _client.post(
                f"http://{ip}/mgr", params={"a": "getHtmlData_boardParams"},
                content=body.encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                auth=auth, timeout=TIMEOUT + 5,
            )
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        if action == "settings-write":
            allowed = {"devId_stra", "devName_stra", "daily_rst", "daily_rst_iv",
                       "cirn1", "cims1", "cimd1", "cirn2", "cims2", "cimd2",
                       "sqgl", "qcsq"}
            patch = {k: str(v) for k, v in (req.settings or {}).items() if k in allowed}
            if not patch:
                raise HTTPException(400, "无有效设置项")
            # cimd 0-3；cims 建议 <=15；qcsq 0 或 20~99999
            for k in ("cimd1", "cimd2"):
                if k in patch and patch[k] not in ("0", "1", "2", "3"):
                    raise HTTPException(400, f"{k} 只能是 0/1/2/3")
            for k in ("cims1", "cims2"):
                if k in patch:
                    v = int(patch[k])
                    if v < 1 or v > 600:
                        raise HTTPException(400, f"{k} 超出 1~600")
            if "qcsq" in patch:
                v = int(patch["qcsq"])
                if v != 0 and not (20 <= v <= 99999):
                    raise HTTPException(400, "qcsq 只能是 0 或 20~99999")
            # 先读回现有值，只覆盖指定字段，其余原样写回（跨型号安全）
            keys = ["devId_stra", "devName_stra", "daily_rst", "daily_rst_iv",
                    "cirn1", "cims1", "cimd1", "cirn2", "cims2", "cimd2",
                    "sqgl", "qcsq"]
            body = "keys=" + json.dumps({"keys": keys}, ensure_ascii=False)
            rr = _client.post(
                f"http://{ip}/mgr", params={"a": "getHtmlData_boardParams"},
                content=body.encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                auth=auth, timeout=TIMEOUT + 5,
            )
            current = (_safe_json(rr) or {}).get("data", {}) or {}
            current.update(patch)
            r = _client.post(
                f"http://{ip}/mgr", params={"a": "saveBoardParams"},
                data=current, auth=auth, timeout=TIMEOUT + 8,
            )
            return {"ok": r.status_code == 200, "raw": _safe_json(r),
                    "changed": patch}

        # ---------- 消息模板 patch（只改指定 ID 段，其余原样保留） ----------
        if action == "template-patch":
            tpls = req.templates or {}
            if not tpls:
                raise HTTPException(400, "无模板内容")
            # key 必须是消息 ID（数字），value 是 JSON 字符串
            for k, v in tpls.items():
                if not str(k).isdigit() or not isinstance(v, str) or len(v) > 8000:
                    raise HTTPException(400, "模板格式不合法（ID 需为数字，内容 <8000 字）")
                try:
                    json.loads(v)  # 必须是合法 JSON
                except Exception:
                    raise HTTPException(400, f"模板 {k} 不是合法 JSON")
            profile = read_profile(ip, req.user, req.password)
            if not profile:
                return {"ok": False, "error": "读取配置失败"}
            parts = re.split(r'(~~--==~~--==)', profile)
            changed = []
            for i, seg in enumerate(parts):
                m = re.match(r'\s*(\d{3})\s*\n', seg)
                if m and m.group(1) in tpls:
                    mid = m.group(1)
                    parts[i] = "\n" + mid + "\n" + tpls[mid] + "\n"
                    changed.append(mid)
            missing = [k for k in tpls if k not in changed]
            after = "".join(parts)
            result = {"ok": True, "changed": changed, "missing": missing,
                      "before_len": len(profile), "after_len": len(after)}
            if changed:
                result["written"] = write_profile(ip, req.user, req.password, after)
                result["ok"] = bool(result["written"])
            return result

        if action == "template-read":
            profile = read_profile(ip, req.user, req.password)
            if not profile:
                return {"ok": False, "error": "读取配置失败"}
            parts = re.split(r'~~--==~~--==', profile)
            templates = {}
            for seg in parts:
                m = re.match(r'\s*(\d{3})\s*\n', seg)
                if m:
                    body_seg = seg[m.end():].strip()
                    templates[m.group(1)] = body_seg
            return {"ok": True, "templates": templates}

        raise HTTPException(400, f"未知 action: {action}")
    except HTTPException:
        raise
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _safe_json(r):
    try:
        return r.json()
    except Exception:
        return r.text[:500]


@app.get("/health")
def health():
    return {"ok": True, "service": "lvyou-agent"}
