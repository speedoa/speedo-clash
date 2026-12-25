#!/usr/bin/env python3
"""Mock Mihomo external-controller，仅供本地测试，不进镜像。

记录收到的写操作到 /__calls，供测试脚本断言。
用法：python3 tests/mock_mihomo.py [port]（默认 19090）
要求 Authorization: Bearer test-secret（验证面板正确带 secret）。
"""
import json
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

CALLS = []
STATE = {"mode": "rule", "now": {"🚀 节点选择": "🇭🇰 香港 01"}}

PROXIES = {
    # 嵌套组：父组里只有两个子策略组（用户截图的“其他流量”场景）
    "⚓ 其他流量": {"type": "Selector", "now": "👉 手动选择",
                    "all": ["👉 手动选择", "🚀 直接连接"]},
    "👉 手动选择": {"type": "Selector", "now": "🇭🇰 香港 01",
                    "all": ["🇭🇰 香港 01", "🇯🇵 日本 01", "🇺🇲 美国 BGP", "♻️ 自动选择"]},
    "🚀 直接连接": {"type": "Selector", "now": "DIRECT", "all": ["DIRECT"]},
    # 循环引用，验证最终节点解析不会死循环
    "🔁 循环组A": {"type": "Selector", "now": "🔁 循环组B", "all": ["🔁 循环组B"]},
    "🔁 循环组B": {"type": "Selector", "now": "🔁 循环组A", "all": ["🔁 循环组A"]},
    "🚀 节点选择": {"type": "Selector", "now": "🇭🇰 香港 01",
                    "all": ["🇭🇰 香港 01", "🇯🇵 日本 01", "🇺🇲 美国 BGP", "♻️ 自动选择"]},
    "🎬 国外媒体": {"type": "Selector", "now": "🇯🇵 日本 01",
                    "all": ["🇭🇰 香港 01", "🇯🇵 日本 01"]},
    "♻️ 自动选择": {"type": "URLTest", "now": "🇭🇰 香港 01",
                    "all": ["🇭🇰 香港 01", "🇯🇵 日本 01"]},
    "GLOBAL": {"type": "Selector", "now": "DIRECT", "all": ["DIRECT", "🇭🇰 香港 01"]},
    "🇭🇰 香港 01": {"type": "Shadowsocks", "history": [{"delay": 42}]},
    "🇯🇵 日本 01": {"type": "Trojan", "history": [{"delay": 180}]},
    "🇺🇲 美国 BGP": {"type": "Vless", "history": [{"delay": 420}]},
    "DIRECT": {"type": "Direct", "history": []},
}
DELAYS = {"🇭🇰 香港 01": 38, "🇯🇵 日本 01": 165, "🇺🇲 美国 BGP": 405}
CONNECTIONS = [
    {"id": "11111111-1111-4111-8111-111111111111",
     "metadata": {"host": "www.youtube.com", "destinationIP": "142.250.0.1",
                  "destinationPort": "443", "sourceIP": "192.168.1.50",
                  "network": "tcp", "type": "HTTPS",
                  "processPath": "/should/be/trimmed"},
     "upload": 102400, "download": 5242880,
     "start": "2026-12-25T19:00:00+08:00",
     "chains": ["📹 Youtube", "👉 手动选择", "🇭🇰 香港 01"],
     "rule": "DomainSuffix", "rulePayload": "youtube.com",
     "extraField": "should-be-trimmed"},
    {"id": "22222222-2222-4222-8222-222222222222",
     "metadata": {"host": "", "destinationIP": "203.0.113.8",
                  "destinationPort": "853", "sourceIP": "192.168.1.51",
                  "network": "udp", "type": "DNS"},
     "upload": 2048, "download": 4096,
     "start": "2026-12-25T19:05:00+08:00",
     "chains": ["DIRECT"], "rule": "Match", "rulePayload": ""},
    {"id": "33333333-3333-4333-8333-333333333333",
     "metadata": {"host": "api.openai.com", "destinationIP": "198.51.100.7",
                  "destinationPort": "443", "sourceIP": "192.168.1.50",
                  "network": "tcp", "type": "HTTPS"},
     "upload": 51200, "download": 102400,
     "start": "2026-12-25T19:02:00+08:00",
     "chains": ["💬 OpenAi", "🇺🇲 美国 BGP"],
     "rule": "DomainSuffix", "rulePayload": "openai.com"},
]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_json(self, obj, code=200):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_req(self, method):
        path = urllib.parse.urlparse(self.path).path
        if path == "/__calls":
            return self.send_json(CALLS)
        if self.headers.get("Authorization") != "Bearer test-secret":
            return self.send_json({"message": "unauthorized"}, 401)
        body = {}
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            body = json.loads(self.rfile.read(n) or b"{}")
        parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
        if method == "GET" and path == "/version":
            return self.send_json({"version": "v1.19.0-mock", "meta": True})
        if method == "GET" and path == "/configs":
            return self.send_json({"mode": STATE["mode"], "mixed-port": 7890})
        if method == "PATCH" and path == "/configs":
            STATE["mode"] = body.get("mode", STATE["mode"])
            CALLS.append(["PATCH", "/configs", body])
            return self.send_json({}, 204)
        if method == "GET" and path == "/proxies":
            proxies = json.loads(json.dumps(PROXIES))
            for g, now in STATE["now"].items():
                proxies[g]["now"] = now
            return self.send_json({"proxies": proxies})
        if method == "PUT" and len(parts) == 2 and parts[0] == "proxies":
            STATE["now"][parts[1]] = body.get("name")
            CALLS.append(["PUT", "/proxies/" + parts[1], body])
            return self.send_json({}, 204)
        if method == "GET" and len(parts) == 3 and parts[0] == "proxies" and parts[2] == "delay":
            d = DELAYS.get(parts[1])
            if d is None:
                return self.send_json({"message": "timeout"}, 504)
            return self.send_json({"delay": d})
        if method == "GET" and path == "/providers/proxies":
            return self.send_json({"providers": {
                "机场订阅A": {"vehicleType": "HTTP",
                              "updatedAt": "2026-12-25T10:00:00+08:00",
                              "proxies": [{}, {}, {}]},
                "default": {"vehicleType": "Compatible", "proxies": []},
            }})
        if method == "PUT" and len(parts) == 3 and parts[:2] == ["providers", "proxies"]:
            CALLS.append(["PUT", "/providers/proxies/" + parts[2], body])
            return self.send_json({}, 204)
        if method == "GET" and path == "/connections":
            return self.send_json({"connections": CONNECTIONS,
                                   "uploadTotal": 12345678,
                                   "downloadTotal": 987654321})
        if method == "DELETE" and path == "/connections":
            CALLS.append(["DELETE", "/connections", body])
            CONNECTIONS.clear()
            return self.send_json({}, 204)
        if method == "DELETE" and len(parts) == 2 and parts[0] == "connections":
            CALLS.append(["DELETE", "/connections/" + parts[1], body])
            CONNECTIONS[:] = [c for c in CONNECTIONS if c["id"] != parts[1]]
            return self.send_json({}, 204)
        return self.send_json({"message": "not found"}, 404)

    do_GET = lambda s: s.handle_req("GET")
    do_PUT = lambda s: s.handle_req("PUT")
    do_PATCH = lambda s: s.handle_req("PATCH")
    do_DELETE = lambda s: s.handle_req("DELETE")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19090
    print("mock mihomo on", port)
    HTTPServer(("127.0.0.1", port), H).serve_forever()
