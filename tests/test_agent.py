"""本地集成测试：起一个 mock 绿邮板子，验证 agent 的扫描和全部批量命令。"""
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("AGENT_TOKEN", "test-token")
os.environ.setdefault("TIMEOUT", "2")

BOARD_IP = "10.0.0.1"  # 合法内网 IP；transport 把它重定向到本地 mock 端口

STATE = {
    "profile": "OLD_HOST=1\nKEEP=2\n~~--==~~--==\n501\n{\"msgtype\":\"text\",\"text\":{\"content\":\"old\"}}\n",
    "forward": {},
    "wifi": None,
    "sim": None,
    "sms": None,
    "dial": None,
    "reboot": 0,
    "pwd_admin": None,
    "pwd_user": None,
    "settings": {"cirn1": "2", "cimd1": "2", "cims1": "10", "sqgl": "30", "qcsq": "0"},
}


class Board(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _auth_ok(self):
        return "Digest username=" in (self.headers.get("Authorization") or "")

    def _require(self):
        if self._auth_ok():
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Digest realm="asyncesp", nonce="n", qop="auth"')
        self.end_headers()
        return False

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/ctrl":
            STATE["dial"] = q
            return self._json({"code": 0})
        if not self._require():
            return
        if u.path == "/ota":
            return self._json({"success": True, "newVer": "v200"})
        if u.path == "/ap":
            STATE["wifi"] = (q.get("ssid"), q.get("pwd"))
            return self._json({"success": True})
        if u.path == "/mgr" and q.get("a") == "sendsms":
            STATE["sms"] = (q.get("sid"), q.get("phone"), q.get("content"))
            return self._json({"success": True})
        if u.path == "/mgr" and q.get("a") == "devRestart":
            STATE["reboot"] += 1
            return self._json({"success": True})
        return self._json({"success": True})

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "ignore")
        form = dict(urllib.parse.parse_qsl(raw))
        if u.path == "/saveForwardConfig" and not self._require():
            return
        if u.path != "/saveForwardConfig" and not self._require():
            return
        if u.path == "/saveForwardConfig":
            STATE["forward"] = form
            return self._json({"success": True})
        if u.path == "/mgr":
            a = q.get("a")
            if a == "getHtmlData_index":
                return self._json({"success": True, "data": {
                    "DEV_ID": "DEV-001", "DEV_VER": "v153",
                    "SIM1_PHNUM": "13800000001", "SIM2_PHNUM": "13800000002",
                    "SIM1_OP": "CMCC", "SIM2_OP": "CUCC",
                    "SIM1_STA": "ready", "SIM2_STA": "ready", "WIFI_NAME": "test-ap",
                }})
            if a == "getHtmlData_propfMgr":
                return self._json({"success": True, "data": {"PROPF": STATE["profile"]}})
            if a == "getHtmlData_passwdMgr":
                return self._json({"success": True, "data": {"TOKEN": "board-token"}})
            if a == "updateProf":
                STATE["profile"] = form.get("propf", "")
                return self._json({"success": True})
            if a == "updatePhnum":
                STATE["sim"] = (form.get("sim1Phnum"), form.get("sim2Phnum"))
                return self._json({"success": True})
            if a == "saveAdminPwd":
                STATE["pwd_admin"] = form.get("newadminpwd1")
                return self._json({"success": True})
            if a == "saveUserPwd":
                STATE["pwd_user"] = form.get("userpwd")
                return self._json({"success": True})
            if a == "getHtmlData_boardParams":
                return self._json({"success": True, "data": dict(STATE["settings"])})
            if a == "saveBoardParams":
                STATE["settings"].update(form)
                return self._json({"success": True})
        return self._json({"success": True})


class RedirectTransport(httpx.BaseTransport):
    """把发往 BOARD_IP 的请求转到本地 mock 端口，其他 IP 直接失败。"""

    def __init__(self, port):
        self.inner = httpx.HTTPTransport()
        self.port = port

    def handle_request(self, request):
        if request.url.host != BOARD_IP:
            return httpx.Response(503)
        url = httpx.URL(request.url).copy_with(host="127.0.0.1", port=self.port)
        return self.inner.handle_request(
            httpx.Request(request.method, url, headers=request.headers, content=request.content)
        )


def run():
    from fastapi.testclient import TestClient
    import agent.main as agent_main
    from agent.main import app

    server = ThreadingHTTPServer(("127.0.0.1", 0), Board)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    agent_main._client = httpx.Client(transport=RedirectTransport(port), timeout=2)
    ip = BOARD_IP
    client = TestClient(app)
    H = {"X-Agent-Token": "test-token"}

    def cmd(action, **kw):
        return client.post(f"/cmd/{action}", json={"ip": ip, **kw}, headers=H)

    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))
        print(("PASS " if cond else "FAIL ") + name + (" | " + str(detail) if detail else ""))

    check("health", client.get("/health").json()["ok"])
    check("auth required", client.post("/scan", json={}).status_code == 401)

    found = client.post("/scan", json={"cidr": "10.0.0.0/30", "user": "admin", "pw": "admin"}, headers=H).json()
    devs = found.get("devices", [])
    check("scan finds board", len(devs) == 1 and devs[0]["id"] == "DEV-001", devs)
    check("scan reads SIM/status", bool(devs and devs[0].get("SIM1_PHNUM") and devs[0].get("wifi")), devs[:1])

    r = cmd("sms", phone="13900000000", content="hello", slot=2).json()
    check("sms send", r.get("ok") and STATE["sms"] == ("2", "13900000000", "hello"), (r, STATE["sms"]))

    r = cmd("wifi-set", wifi_ssid="new-ssid", wifi_pwd="new-pwd").json()
    check("wifi set", r.get("ok") and STATE["wifi"] == ("new-ssid", "new-pwd"), (r, STATE["wifi"]))

    r = cmd("sim-set", sim1="111", sim2="222").json()
    check("sim set", r.get("ok") and STATE["sim"] == ("111", "222"), (r, STATE["sim"]))

    r = cmd("forward-set", method="90", forward={"LYWEB_API_URL": "https://x/hook", "EVIL": "1"}).json()
    check("forward set", r.get("ok") and STATE["forward"].get("method") == "90"
          and STATE["forward"].get("LYWEB_API_URL") == "https://x/hook"
          and "EVIL" not in STATE["forward"], (r, STATE["forward"]))

    r = cmd("config-read").json()
    check("config read", "OLD_HOST=1" in r.get("profile", ""), r.get("profile"))

    r = cmd("config-regex", pattern="OLD_HOST", replacement="NEW_HOST", preview=True).json()
    check("config regex preview", r.get("replaced") == 1 and "NEW_HOST" in r.get("after", "")
          and "NEW_HOST" not in STATE["profile"], (r, STATE["profile"]))

    r = cmd("config-regex", pattern="OLD_HOST", replacement="NEW_HOST").json()
    check("config regex write", r.get("ok") and r.get("written") and "NEW_HOST" in STATE["profile"], r)

    r = cmd("dial", phone="13900000000", tts="有人找你", duration=30, tts_times=2).json()
    check("tts dial", r.get("ok") and STATE["dial"].get("token") == "board-token"
          and STATE["dial"].get("cmd") == "teldial" and STATE["dial"].get("p4") == "有人找你", (r, STATE["dial"]))

    for action in ("ota-check", "ota-upgrade", "status"):
        check(action, cmd(action).json().get("ok"))

    # 新动作：备份 / 重启 / 密码 / 运行参数 / 模板
    r = cmd("backup").json()
    check("backup", r.get("ok") and r.get("length", 0) > 0, r.get("length"))

    r = cmd("reboot").json()
    check("reboot", r.get("ok") and STATE["reboot"] == 1, STATE["reboot"])

    r = cmd("pwd-admin", new_pwd="newpass123", old_pwd="admin").json()
    check("pwd admin", r.get("ok") and STATE["pwd_admin"] == "newpass123", STATE["pwd_admin"])

    r = cmd("pwd-user", new_pwd="123456").json()
    check("pwd user", r.get("ok") and STATE["pwd_user"] == "123456", STATE["pwd_user"])

    r = cmd("settings-read").json()
    check("settings read", r.get("ok") and r["raw"]["data"].get("cimd1") == "2", r)

    r = cmd("settings-write", settings={"cimd1": "3", "cims1": "12", "bad_key": "x"}).json()
    check("settings write", r.get("ok") and STATE["settings"]["cimd1"] == "3"
          and STATE["settings"]["cims1"] == "12" and "bad_key" not in STATE["settings"], STATE["settings"])

    bad_settings = cmd("settings-write", settings={"cimd1": "9"})
    check("settings invalid rejected", bad_settings.status_code == 400, bad_settings.status_code)

    r = cmd("template-read").json()
    check("template read", r.get("ok") and "501" in r.get("templates", {}), list(r.get("templates", {}))[:5])

    new_tpl = json.dumps({"msgtype": "text", "text": {"content": "NEW {{smsBd}}"}})
    r = cmd("template-patch", templates={"501": new_tpl}).json()
    check("template patch", r.get("ok") and "501" in r.get("changed", [])
          and "NEW {{smsBd}}" in STATE["profile"], (r, STATE["profile"][:150]))

    bad = client.post("/cmd/sms", json={"ip": "8.8.8.8", "phone": "1", "content": "x"}, headers=H)
    check("SSRF blocked", bad.status_code == 400, bad.status_code)

    server.shutdown()
    failed = [n for n, ok, _ in checks if not ok]
    print(f"\n{len(checks) - len(failed)}/{len(checks)} passed")
    if failed:
        raise SystemExit("FAILED: " + ", ".join(failed))


if __name__ == "__main__":
    run()
