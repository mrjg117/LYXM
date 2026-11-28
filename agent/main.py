# lvyou-console agent — 跑在 NAS 上，经隧道只暴露 HTTPS 给云 Worker
# 职责：1) 扫描局域网绿邮板子  2) 代理批量命令（处理 Digest 认证）
# Worker 不碰内网 IP、不碰 Digest/MD5。
import ipaddress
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


def check_token(x_agent_token: Optional[str] = Header(None)):
    if AGENT_TOKEN and x_agent_token != AGENT_TOKEN:
        raise HTTPException(401, "bad agent token")


REALM = "asyncesp"  # 绿邮板子 /mgr 的 Digest realm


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
        # 读状态
        keys = ["DEV_ID", "DEV_VER", "SIM1_PHNUM", "SIM2_PHNUM", "SIM1_OP", "SIM2_OP", "WIFI_NAME"]
        body = "keys=" + __import__("json").dumps({"keys": keys}, ensure_ascii=False)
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
            "wifi": data.get("WIFI_NAME", ""),
        }
    except Exception:
        return None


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


@app.post("/cmd/{action}")
def cmd(action: str, req: CmdReq, x_agent_token: Optional[str] = Header(None)):
    check_token(x_agent_token)
    ip = req.ip
    # 允许内网 IP，拒绝公网地址（SSRF 防护）
    try:
        addr = ipaddress.ip_address(ip)
        if not addr.is_private:
            raise HTTPException(400, "仅允许内网 IP")
    except ValueError:
        raise HTTPException(400, "非法 IP")

    auth = httpx.DigestAuth(req.user, req.password)

    try:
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

        if action == "ota-check":
            r = _client.get(f"http://{ip}/ota", params={"a": "chkNewVer"}, auth=auth)
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        if action == "ota-upgrade":
            r = _client.get(f"http://{ip}/ota", params={"a": "updOtaOnline"}, auth=auth)
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

        if action == "status":
            r = _client.get(f"http://{ip}/mgr", auth=auth)
            return {"ok": r.status_code == 200, "raw": _safe_json(r)}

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
