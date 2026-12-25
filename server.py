#!/usr/bin/env python3
"""Speedo Clash — OpenClash / Mihomo 节点管理面板。

单文件、仅 Python 标准库。部署在任意能访问 Mihomo external-controller
(默认 9090) 的机器上，用 Docker 运行即可。

安全模型：
- 面板密码二选一：PANEL_PASSWORD 环境变量（优先），或首次打开面板时
  在设置页设定（只存加盐哈希到 DATA_DIR/password.hash）。没有默认密码。
- 首次设置只接受局域网/回环直连请求（看 TCP 源地址，不信任
  X-Forwarded-For；带代理头的请求一律拒绝），密码设好后设置接口永久关闭。
- MIHOMO_SECRET 只存在服务端，永不下发浏览器、永不写日志。
- 后端只放行白名单接口，不做通用透传。
- 反向代理：默认不信任任何转发头。仅当 TRUST_PROXY=1（面板只经
  自己可信的反代访问时才开）才用 X-Forwarded-For 首个 IP 做登录限速/
  审计，并按 X-Forwarded-Proto=https 给会话 cookie 加 Secure。
  首次设置不受 TRUST_PROXY 影响，带代理头一律拒绝。
- 登录页带自生成验证码（4 位、笔画绘制 SVG、5 分钟过期、一次性），
  验证码错误不计入密码失败限速；首次设置页只允许局域网，不加验证码。
- 修改密码（设置页，仅页面设置的密码；env 密码须改环境变量）：校验
  当前密码（失败计入登录限速），新哈希原子替换写入；密码版本号随
  改密递增并写进会话签名，改密前的其他会话全部失效，当前会话换发
  新 cookie 不被踢出。
"""
import hashlib
import hmac
import ipaddress
import json
import os
import random
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.1.5"
MIHOMO_URL = os.environ.get("MIHOMO_URL", "http://127.0.0.1:9090").rstrip("/")
MIHOMO_SECRET = os.environ.get("MIHOMO_SECRET", "")
PANEL_PASSWORD = os.environ.get("PANEL_PASSWORD", "")
PORT = int(os.environ.get("PORT", "18090"))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
# 默认用 http 而非 https：这是 Clash 系测延迟的标准地址，https 会多一轮
# TLS 握手把数字抬高一截，看着像节点堵了，其实是测量方式的问题。
DELAY_TEST_URL = os.environ.get(
    "DELAY_TEST_URL", "http://www.gstatic.com/generate_204")
# 仅当面板只经自己可信的反向代理访问时才开启；直连暴露时开启等于
# 允许任何人伪造 X-Forwarded-For 绕过登录限速。
TRUST_PROXY = os.environ.get("TRUST_PROXY", "").strip().lower() in (
    "1", "true", "yes")
SESSION_DAYS = 7
GROUP_TYPES = {"Selector", "URLTest", "Fallback", "LoadBalance", "Relay"}
MODES = {"rule", "global", "direct"}

os.makedirs(DATA_DIR, exist_ok=True)

PASSWORD_FILE = os.path.join(DATA_DIR, "password.hash")
_PBKDF2_ITERATIONS = 600_000
_setup_lock = threading.Lock()


def stored_password_exists():
    try:
        return os.path.getsize(PASSWORD_FILE) > 0
    except OSError:
        return False


def setup_required():
    """没设 env 密码、也没有存过哈希时，面板处于首次设置模式。"""
    return not PANEL_PASSWORD and not stored_password_exists()


def _hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, _PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        _PBKDF2_ITERATIONS, salt.hex(), digest.hex())


def save_password(password):
    """以 O_EXCL 写入哈希文件，已存在则抛 FileExistsError，防并发覆盖。"""
    raw = (_hash_password(password) + "\n").encode()
    fd = os.open(PASSWORD_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_password_file():
    """返回 (哈希行, 密码版本号)。文件格式：第一行哈希，第二行可选
    version=N（改密时递增）；旧版文件没有第二行，版本号视为 0。"""
    with open(PASSWORD_FILE, encoding="utf-8") as f:
        lines = [x.strip() for x in f.read().splitlines() if x.strip()]
    version = 0
    for line in lines[1:]:
        if line.startswith("version="):
            version = int(line[len("version="):])
    return lines[0], version


def password_version():
    """当前密码版本号，写进会话签名；改密递增后旧会话全部失效。
    env 密码不能在面板里改，版本号恒为 0。"""
    if PANEL_PASSWORD:
        return 0
    try:
        return _read_password_file()[1]
    except (OSError, ValueError, IndexError):
        return 0


def replace_password(password):
    """改密：新哈希 + 递增版本号，原子替换写入（临时文件 600 + rename），
    返回新版本号。调用方须持有 _setup_lock 并已校验当前密码。"""
    _, version = _read_password_file()
    version += 1
    raw = (_hash_password(password) + "\nversion=%d\n" % version).encode()
    tmp = os.path.join(DATA_DIR, ".password.hash.tmp-%s" % secrets.token_hex(6))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(tmp, PASSWORD_FILE)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return version


def verify_password(password):
    if PANEL_PASSWORD:
        return hmac.compare_digest(password.encode(), PANEL_PASSWORD.encode())
    try:
        hash_line, _ = _read_password_file()
        algo, iterations, salt_hex, digest_hex = hash_line.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex),
            int(iterations))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (OSError, ValueError, IndexError):
        return False


_PRIVATE_NETS = [ipaddress.ip_network(c) for c in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def is_private_source(ip_text):
    """只认 TCP 源地址本身是私有/回环网段，不看任何转发头。"""
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_NETS if ip.version == net.version)


def _session_key():
    path = os.path.join(DATA_DIR, "session.key")
    try:
        with open(path, "rb") as f:
            key = f.read().strip()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_hex(32).encode()
    try:
        with open(path, "wb") as f:
            f.write(key)
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


SESSION_KEY = _session_key()


def make_session():
    # exp.密码版本号.sig：改密后版本号递增，旧 cookie 对不上即失效
    payload = "%d.%d" % (int(time.time()) + SESSION_DAYS * 86400,
                         password_version())
    sig = hmac.new(SESSION_KEY, payload.encode(), hashlib.sha256).hexdigest()
    return payload + "." + sig


def check_session(value):
    if not value or "." not in value:
        return False
    payload, sig = value.rsplit(".", 1)
    parts = payload.split(".")
    if len(parts) == 1:
        # v0.1.3 及以前的旧格式（无版本号）：只在从未改过密（版本 0）
        # 时认，升级不踢人；一旦改密，旧格式一并失效。
        if password_version() != 0:
            return False
        exp = parts[0]
    elif len(parts) == 2:
        exp, ver = parts
        if not ver.isdigit() or int(ver) != password_version():
            return False
    else:
        return False
    if not exp.isdigit() or int(exp) < time.time():
        return False
    good = hmac.new(SESSION_KEY, payload.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, good)


_audit_lock = threading.Lock()
AUDIT_KEEP_LINES = 500


def audit(action, **fields):
    rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "action": action}
    rec.update(fields)
    path = os.path.join(DATA_DIR, "audit.log")
    with _audit_lock:
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            # 防无限增长：超过上限只保留最后 500 行，临时文件原子替换，
            # 正在读的 audit_recent 看到的要么是旧文件要么是新文件。
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            if len(lines) > AUDIT_KEEP_LINES:
                tmp = os.path.join(
                    DATA_DIR, ".audit.log.tmp-%s" % secrets.token_hex(6))
                with open(tmp, "w", encoding="utf-8") as f:
                    f.writelines(lines[-AUDIT_KEEP_LINES:])
                os.replace(tmp, path)
        except OSError:
            pass


def audit_recent(limit=50):
    try:
        with open(os.path.join(DATA_DIR, "audit.log"), encoding="utf-8") as f:
            lines = f.readlines()[-limit:]
        return [json.loads(x) for x in reversed(lines) if x.strip()]
    except (OSError, ValueError):
        return []


class MihomoError(Exception):
    pass


def mihomo(method, path, body=None, timeout=8):
    """白名单调用 Mihomo external-controller。path 必须由调用方拼好并已编码。"""
    url = MIHOMO_URL + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if MIHOMO_SECRET:
        req.add_header("Authorization", "Bearer " + MIHOMO_SECRET)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        raise MihomoError("控制器返回 HTTP %d" % e.code)
    except Exception:
        raise MihomoError("无法连接 OpenClash 控制器（%s），请确认 OpenClash 正在运行、"
                          "external-controller 已开启且地址/secret 填写正确。" % MIHOMO_URL)


def q(name):
    return urllib.parse.quote(str(name), safe="")


# 登录限速：同一 IP 5 分钟内失败 5 次锁定 5 分钟
_login_fails = {}


def login_locked(ip):
    now = time.time()
    fails = [t for t in _login_fails.get(ip, []) if now - t < 300]
    _login_fails[ip] = fails
    return len(fails) >= 5


def login_failed(ip):
    _login_fails.setdefault(ip, []).append(time.time())


# ---------- 登录验证码（自生成，不接第三方） ----------
# 4 位数字+大写字母，去掉易混淆的 0/O/1/I/L。字符用 5x7 点阵笔画
# 绘制成 SVG path，绝不用 <text>（否则看源码就能读出答案）；每字符
# 随机旋转/偏移/颜色，再加干扰线和噪点。答案只存哈希、5 分钟过期、
# 一次性（对错都失效），token 走 HttpOnly cookie。
CAPTCHA_CHARS = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
CAPTCHA_TTL = 300
_FONT_5X7 = {
    "2": ("01110", "10001", "00001", "00010", "00100", "01000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("00110", "01000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00010", "01100"),
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "B": ("11110", "10001", "10001", "11110", "10001", "10001", "11110"),
    "C": ("01110", "10001", "10000", "10000", "10000", "10001", "01110"),
    "D": ("11100", "10010", "10001", "10001", "10001", "10010", "11100"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "G": ("01110", "10001", "10000", "10111", "10001", "10001", "01111"),
    "H": ("10001", "10001", "10001", "11111", "10001", "10001", "10001"),
    "J": ("00111", "00010", "00010", "00010", "00010", "10010", "01100"),
    "K": ("10001", "10010", "10100", "11000", "10100", "10010", "10001"),
    "M": ("10001", "11011", "10101", "10101", "10001", "10001", "10001"),
    "N": ("10001", "11001", "10101", "10011", "10001", "10001", "10001"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "Q": ("01110", "10001", "10001", "10001", "10101", "10010", "01101"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "U": ("10001", "10001", "10001", "10001", "10001", "10001", "01110"),
    "V": ("10001", "10001", "10001", "10001", "10001", "01010", "00100"),
    "W": ("10001", "10001", "10001", "10101", "10101", "10101", "01010"),
    "X": ("10001", "01010", "00100", "00100", "00100", "01010", "10001"),
    "Y": ("10001", "01010", "00100", "00100", "00100", "00100", "00100"),
    "Z": ("11111", "00001", "00010", "00100", "01000", "10000", "11111"),
}
_CAPTCHA_COLORS = ("#e2e8f0", "#bae6fd", "#a7f3d0", "#fde68a",
                   "#fbcfe8", "#c4b5fd", "#99f6e4")
_captchas = {}        # token -> (答案哈希, 过期时间)
_captcha_hits = {}    # ip -> [生成时间...]，1 分钟最多 30 次
_captcha_lock = threading.Lock()
_rng = random.SystemRandom()


def _captcha_hash(code):
    return hmac.new(SESSION_KEY, ("captcha:" + code).encode(),
                    hashlib.sha256).hexdigest()


def _captcha_svg(code):
    # 132x48 画布；每字符 5x7 点阵按行合并成笔画段，端点加抖动，
    # 整字随机旋转/偏移。背景与登录卡片同色系，深底浅字。
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="132" '
             'height="48" viewBox="0 0 132 48">',
             '<rect width="132" height="48" rx="10" '
             'fill="rgba(8,13,25,.55)"/>']
    for i, ch in enumerate(code):
        cell_x = 10 + i * 30 + _rng.uniform(-2, 2)
        cell_y = 11 + _rng.uniform(-2.5, 2.5)
        angle = _rng.uniform(-10, 10)
        color = _rng.choice(_CAPTCHA_COLORS)
        scale = _rng.uniform(3.4, 3.9)
        segs = []
        for row_i, row in enumerate(_FONT_5X7[ch]):
            col = 0
            while col < 5:
                if row[col] != "1":
                    col += 1
                    continue
                start = col
                while col < 5 and row[col] == "1":
                    col += 1
                x1 = start * scale + _rng.uniform(-.4, .4)
                x2 = (col - 1) * scale + _rng.uniform(-.4, .4)
                y = row_i * scale + _rng.uniform(-.4, .4)
                if x2 - x1 < 1:  # 单点也画成一小段，圆头笔画才看得见
                    x2 = x1 + 1
                segs.append("M%.1f %.1fL%.1f %.1f" % (x1, y, x2, y))
        dots = "".join(
            '<circle cx="%.1f" cy="%.1f" r="2.1" fill="%s"/>' % (
                c * scale, r * scale, color)
            for r, row in enumerate(_FONT_5X7[ch])
            for c, bit in enumerate(row) if bit == "1")
        parts.append(
            '<g transform="translate(%.1f %.1f) rotate(%.1f 8 12)">'
            '<path d="%s" fill="none" stroke="%s" stroke-width="3.4" '
            'stroke-linecap="round"/>%s</g>'
            % (cell_x, cell_y, angle, "".join(segs), color, dots))
    for _ in range(3):  # 干扰线
        parts.append(
            '<path d="M%.0f %.0fL%.0f %.0f" stroke="%s" '
            'stroke-width="1" opacity=".3"/>'
            % (_rng.uniform(0, 40), _rng.uniform(2, 46),
               _rng.uniform(92, 132), _rng.uniform(2, 46),
               _rng.choice(_CAPTCHA_COLORS)))
    for _ in range(16):  # 噪点
        parts.append('<circle cx="%.0f" cy="%.0f" r="%.1f" fill="%s" '
                     'opacity=".5"/>'
                     % (_rng.uniform(2, 130), _rng.uniform(2, 46),
                        _rng.uniform(.6, 1.4), _rng.choice(_CAPTCHA_COLORS)))
    parts.append("</svg>")
    return "".join(parts)


def captcha_issue(ip):
    """生成一张验证码。返回 (token, svg)；同 IP 刷太快返回 (None, None)。"""
    now = time.time()
    with _captcha_lock:
        for tok in [t for t, (_, exp) in _captchas.items() if exp < now]:
            del _captchas[tok]
        hits = [t for t in _captcha_hits.get(ip, []) if now - t < 60]
        if len(hits) >= 30:
            _captcha_hits[ip] = hits
            return None, None
        hits.append(now)
        _captcha_hits[ip] = hits
        code = "".join(secrets.choice(CAPTCHA_CHARS) for _ in range(4))
        token = secrets.token_urlsafe(24)
        _captchas[token] = (_captcha_hash(code), now + CAPTCHA_TTL)
    return token, _captcha_svg(code)


def captcha_verify(token, answer):
    """一次性校验：无论对错 token 用过即失效；过期/缺失一律不过。"""
    if not token or not isinstance(answer, str):
        return False
    with _captcha_lock:
        rec = _captchas.pop(token, None)
    if not rec or rec[1] < time.time():
        return False
    given = answer.strip().upper()
    return bool(given) and hmac.compare_digest(
        _captcha_hash(given), rec[0])


class Handler(BaseHTTPRequestHandler):
    server_version = "SpeedoClash/" + VERSION

    def log_message(self, fmt, *args):  # 不记录请求细节，避免敏感信息进日志
        pass

    # ---------- 基础 ----------
    def send_json(self, obj, code=200, extra_headers=None):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, TypeError):
            return {}

    def authed(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith("sc_session="):
                return check_session(part[len("sc_session="):])
        return False

    def csrf_ok(self):
        # 自定义请求头：跨站表单无法伪造，配合 SameSite=Lax
        return self.headers.get("X-Speedo-Clash") == "1"

    def client_ip(self):
        """登录限速/审计用的客户端 IP。

        默认看 TCP 源地址；TRUST_PROXY 开启时取 X-Forwarded-For 的
        第一个条目（反代链最前面是真实客户端），解析不了就回退源地址。
        不开 TRUST_PROXY 时转发头完全忽略。
        """
        if TRUST_PROXY:
            xff = self.headers.get("X-Forwarded-For") or ""
            first = xff.split(",")[0].strip()
            if first:
                try:
                    return str(ipaddress.ip_address(first))
                except ValueError:
                    pass
        return self.client_address[0]

    def is_https(self):
        """请求是否经 HTTPS 到达。面板本身只听 HTTP，HTTPS 只可能来自
        反代的 X-Forwarded-Proto，且仅在 TRUST_PROXY 开启时才信。"""
        if not TRUST_PROXY:
            return False
        proto = (self.headers.get("X-Forwarded-Proto") or "")
        return proto.split(",")[0].strip().lower() == "https"

    def captcha_cookie(self, value, max_age):
        cookie = ("sc_captcha=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax"
                  % (value, max_age))
        if self.is_https():
            cookie += "; Secure"
        return cookie

    def cookie_value(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith(name + "="):
                return part[len(name) + 1:]
        return ""

    def session_cookie(self, value, max_age):
        cookie = ("sc_session=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax"
                  % (value, max_age))
        if self.is_https():
            cookie += "; Secure"
        return cookie

    # ---------- 路由 ----------
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/health":
            return self.send_json({"status": "ok", "version": VERSION})
        if path in ("/", "/index.html"):
            raw = (PAGE.replace("__VERSION__", VERSION)
                   .replace("__SETUP_REQUIRED__",
                            "true" if setup_required() else "false")
                   .encode())
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)
            return
        if not path.startswith("/api/"):
            return self.send_json({"error": "not found"}, 404)
        if path == "/api/captcha":
            if setup_required():
                return self.send_json({"error": "尚未设置面板密码"}, 401)
            token, svg = captcha_issue(self.client_ip())
            if token is None:
                return self.send_json(
                    {"error": "验证码刷新太频繁，请稍后再试"}, 429)
            raw = svg.encode()
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Set-Cookie",
                             self.captcha_cookie(token, CAPTCHA_TTL))
            self.end_headers()
            self.wfile.write(raw)
            return
        if setup_required():
            return self.send_json({"error": "尚未设置面板密码"}, 401)
        if not self.authed():
            return self.send_json({"error": "未登录"}, 401)
        try:
            if path == "/api/overview":
                return self.send_json(self.overview())
            if path == "/api/proxies":
                return self.send_json({"groups": self.groups()})
            if path == "/api/providers":
                return self.send_json({"providers": self.providers()})
            if path == "/api/connections":
                return self.send_json(self.connections())
            if path == "/api/settings":
                return self.send_json({
                    "mihomo_url": MIHOMO_URL,
                    "secret_set": bool(MIHOMO_SECRET),
                    "password_source": "env" if PANEL_PASSWORD else "file",
                    "version": VERSION,
                    "audit": audit_recent(),
                })
        except MihomoError as e:
            return self.send_json({"error": str(e)}, 502)
        return self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if not self.csrf_ok():
            return self.send_json({"error": "请求被拒绝"}, 403)
        body = self.read_json()
        if path == "/api/setup":
            return self.handle_setup(body)
        if setup_required():
            return self.send_json({"error": "尚未设置面板密码"}, 401)
        if path == "/api/login":
            return self.login(body)
        if not self.authed():
            return self.send_json({"error": "未登录"}, 401)
        try:
            if path == "/api/logout":
                return self.send_json({"ok": True}, extra_headers={
                    "Set-Cookie": self.session_cookie("", 0)})
            if path == "/api/password":
                return self.change_password(body)
            if path == "/api/switch":
                group, name = body.get("group", ""), body.get("name", "")
                if not group or not name:
                    return self.send_json({"error": "缺少 group/name"}, 400)
                mihomo("PUT", "/proxies/" + q(group), {"name": name})
                audit("switch", group=group, node=name, ip=self.client_ip())
                return self.send_json({"ok": True})
            if path == "/api/delay":
                name = body.get("name", "")
                if not name:
                    return self.send_json({"error": "缺少 name"}, 400)
                qs = urllib.parse.urlencode(
                    {"timeout": 5000, "url": DELAY_TEST_URL})
                try:
                    r = mihomo("GET", "/proxies/" + q(name) + "/delay?" + qs,
                               timeout=7)
                    return self.send_json({"name": name, "delay": r.get("delay")})
                except MihomoError:
                    return self.send_json({"name": name, "delay": None})
            if path == "/api/mode":
                mode = body.get("mode", "")
                if mode not in MODES:
                    return self.send_json({"error": "模式不合法"}, 400)
                mihomo("PATCH", "/configs", {"mode": mode})
                audit("mode", mode=mode, ip=self.client_ip())
                return self.send_json({"ok": True})
            if path == "/api/provider-update":
                name = body.get("name", "")
                if not name:
                    return self.send_json({"error": "缺少 name"}, 400)
                mihomo("PUT", "/providers/proxies/" + q(name), timeout=30)
                audit("provider-update", provider=name, ip=self.client_ip())
                return self.send_json({"ok": True})
            if path == "/api/connections/close":
                if body.get("all") is True:
                    count = len(mihomo("GET", "/connections")
                                .get("connections") or [])
                    mihomo("DELETE", "/connections")
                    audit("close-connections", count=count,
                          ip=self.client_ip())
                    return self.send_json(
                        {"ok": True, "all": True, "count": count})
                cid = body.get("id", "")
                # 连接 id 是 uuid 形态；只放行安全字符，防路径穿越
                if not isinstance(cid, str) or not re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", cid):
                    return self.send_json({"error": "连接 id 不合法"}, 400)
                mihomo("DELETE", "/connections/" + q(cid))
                audit("close-connection", id=cid, ip=self.client_ip())
                return self.send_json({"ok": True, "id": cid, "count": 1})
        except MihomoError as e:
            return self.send_json({"error": str(e)}, 502)
        return self.send_json({"error": "not found"}, 404)

    def handle_setup(self, body):
        # 密码已存在（env 或哈希文件）后永久关闭
        if not setup_required():
            return self.send_json(
                {"error": "面板密码已设置，首次设置已关闭"}, 409)
        # 只接受局域网/回环直连：看 TCP 源地址，绝不信任 X-Forwarded-For。
        # 带转发头的请求说明经过了反向代理（源地址会是代理的内网地址），
        # 一律拒绝，避免面板先暴露公网时被远程抢先设密码。
        # TRUST_PROXY 开不开都不影响这里。
        proxied = any(self.headers.get(h) for h in
                      ("X-Forwarded-For", "X-Forwarded-Proto",
                       "X-Real-IP", "Forwarded"))
        if proxied or not is_private_source(self.client_address[0]):
            return self.send_json(
                {"error": "为安全起见，首次设置密码只能在局域网内直连完成："
                          "请在家里 Wi-Fi 下打开面板的内网地址设置，"
                          "不要通过公网或反向代理访问。"}, 403)
        pw = body.get("password", "")
        confirm = body.get("confirm_password", body.get("confirm", ""))
        if not isinstance(pw, str) or len(pw) < 8:
            return self.send_json({"error": "密码至少 8 位"}, 400)
        if len(pw) > 256:
            return self.send_json({"error": "密码太长（最多 256 位）"}, 400)
        if pw != confirm:
            return self.send_json({"error": "两次输入的密码不一致"}, 400)
        with _setup_lock:
            if not setup_required():  # 并发下别人刚设好
                return self.send_json(
                    {"error": "面板密码已设置，首次设置已关闭"}, 409)
            try:
                save_password(pw)
            except FileExistsError:
                return self.send_json(
                    {"error": "面板密码已设置，首次设置已关闭"}, 409)
            except OSError:
                return self.send_json(
                    {"error": "保存密码失败，请检查数据目录是否可写"}, 500)
        audit("setup")
        return self.send_json({"ok": True})

    def login(self, body):
        ip = self.client_ip()
        if login_locked(ip):
            return self.send_json({"error": "失败次数过多，请 5 分钟后再试"}, 429)
        if not captcha_verify(self.cookie_value("sc_captcha"),
                              body.get("captcha", "")):
            return self.send_json(
                {"error": "验证码不正确或已过期，请重新输入"}, 400)
        pw = str(body.get("password", ""))
        if not verify_password(pw):
            login_failed(ip)
            return self.send_json({"error": "密码不对"}, 401)
        _login_fails.pop(ip, None)
        cookie = self.session_cookie(make_session(), SESSION_DAYS * 86400)
        return self.send_json({"ok": True}, extra_headers={"Set-Cookie": cookie})

    def change_password(self, body):
        ip = self.client_ip()
        if PANEL_PASSWORD:
            return self.send_json(
                {"error": "面板密码由环境变量 PANEL_PASSWORD 管理，"
                          "不能在面板里修改；请改环境变量后重建容器。"}, 400)
        if login_locked(ip):
            return self.send_json({"error": "失败次数过多，请 5 分钟后再试"}, 429)
        current = body.get("current_password", "")
        new = body.get("new_password", "")
        confirm = body.get("confirm_password", body.get("confirm", ""))
        if not all(isinstance(x, str) for x in (current, new, confirm)):
            return self.send_json({"error": "参数不合法"}, 400)
        if len(new) < 8:
            return self.send_json({"error": "新密码至少 8 位"}, 400)
        if len(new) > 256:
            return self.send_json({"error": "新密码太长（最多 256 位）"}, 400)
        if new != confirm:
            return self.send_json({"error": "两次输入的新密码不一致"}, 400)
        if new == current:
            return self.send_json({"error": "新密码不能和当前密码相同"}, 400)
        with _setup_lock:
            # 锁内校验当前密码再替换，避免并发改密互相覆盖
            if not verify_password(current):
                login_failed(ip)  # 猜当前密码同样计入限速
                return self.send_json({"error": "当前密码不对"}, 401)
            try:
                replace_password(new)
            except (OSError, ValueError, IndexError):
                return self.send_json(
                    {"error": "保存密码失败，请检查数据目录是否可写"}, 500)
        _login_fails.pop(ip, None)
        audit("password-change", ip=ip)
        # 版本号已递增，其他会话失效；给当前会话换发新 cookie 不踢自己
        cookie = self.session_cookie(make_session(), SESSION_DAYS * 86400)
        return self.send_json({"ok": True}, extra_headers={"Set-Cookie": cookie})

    # ---------- Mihomo 数据整理 ----------
    def overview(self):
        out = {"controller_ok": True, "version": None, "mode": None,
               "connections": None, "upload_total": None, "download_total": None}
        try:
            out["version"] = mihomo("GET", "/version").get("version")
            out["mode"] = mihomo("GET", "/configs").get("mode")
            conn = mihomo("GET", "/connections")
            out["connections"] = len(conn.get("connections") or [])
            out["upload_total"] = conn.get("uploadTotal")
            out["download_total"] = conn.get("downloadTotal")
        except MihomoError as e:
            out["controller_ok"] = False
            out["error"] = str(e)
        return out

    @staticmethod
    def resolve_final(proxies, start):
        """沿嵌套策略组的 now 链解析到最终节点（防环、限深 10）。"""
        cur, seen = start, set()
        for _ in range(10):
            if not cur or cur in seen:
                break
            seen.add(cur)
            p = proxies.get(cur) or {}
            if p.get("type") not in GROUP_TYPES or not p.get("now"):
                break
            cur = p["now"]
        return cur

    def groups(self):
        proxies = mihomo("GET", "/proxies").get("proxies") or {}
        groups = []
        for name, p in proxies.items():
            if p.get("type") not in GROUP_TYPES:
                continue
            nodes = []
            for node_name in p.get("all") or []:
                node = proxies.get(node_name) or {}
                hist = node.get("history") or []
                delay = hist[-1].get("delay") if hist else None
                is_group = node.get("type") in GROUP_TYPES
                member = {"name": node_name, "type": node.get("type", ""),
                          "delay": delay or None, "is_group": is_group}
                if is_group:
                    member["now"] = node.get("now")
                    member["node_count"] = len(node.get("all") or [])
                    final = self.resolve_final(proxies, node.get("now"))
                    member["final"] = final if final != node.get("now") else None
                nodes.append(member)
            now = p.get("now")
            final = self.resolve_final(proxies, now)
            groups.append({
                "name": name, "type": p.get("type"), "now": now,
                "final": final if final != now else None,
                "switchable": p.get("type") == "Selector", "nodes": nodes,
            })
        # GLOBAL 放最后，其余保持控制器返回顺序
        groups.sort(key=lambda g: g["name"] == "GLOBAL")
        return groups

    def providers(self):
        provs = mihomo("GET", "/providers/proxies").get("providers") or {}
        out = []
        for name, p in provs.items():
            if p.get("vehicleType") == "Compatible":
                continue
            out.append({
                "name": name,
                "vehicle_type": p.get("vehicleType", ""),
                "updated_at": p.get("updatedAt", ""),
                "node_count": len(p.get("proxies") or []),
            })
        return out

    def connections(self):
        """当前连接列表，只保留页面需要的字段，不透传控制器原始数据。"""
        data = mihomo("GET", "/connections")
        out = []
        for c in data.get("connections") or []:
            meta = c.get("metadata") or {}
            out.append({
                "id": c.get("id", ""),
                "host": meta.get("host", ""),
                "destinationIP": meta.get("destinationIP", ""),
                "destinationPort": meta.get("destinationPort", ""),
                "sourceIP": meta.get("sourceIP", ""),
                "network": meta.get("network", ""),
                "type": meta.get("type", ""),
                "rule": c.get("rule", ""),
                "rulePayload": c.get("rulePayload", ""),
                "chains": c.get("chains") or [],
                "upload": c.get("upload") or 0,
                "download": c.get("download") or 0,
                "start": c.get("start", ""),
            })
        return {"connections": out, "count": len(out),
                "upload_total": data.get("uploadTotal"),
                "download_total": data.get("downloadTotal")}


PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f4f6fb">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0f1420">
<title>Speedo Clash</title>
<style>
:root{--bg:#f4f6fb;--card:#fff;--text:#17202e;--muted:#5f6b7d;--border:#e3e8f2;
--accent:#5865f2;--good:#1faa59;--warn:#e67e22;--bad:#e5484d;
--shadow:0 2px 10px rgba(23,32,46,.06)}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0f1420;--card:#1a2233;
--text:#e8edf7;--muted:#8b97ad;--border:#27334a;--shadow:none}}
:root[data-theme=dark]{--bg:#0f1420;--card:#1a2233;--text:#e8edf7;--muted:#8b97ad;
--border:#27334a;--shadow:none}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
button{font:inherit;color:inherit;background:none;border:none;cursor:pointer}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:10px;
padding:14px 18px;background:var(--bg)}
header h1{font-size:19px;margin:0;flex:1;min-width:0;white-space:nowrap;
overflow:hidden;text-overflow:ellipsis}
header .ver{color:var(--muted);font-size:12px;font-weight:400}
.iconbtn{width:38px;height:38px;border-radius:12px;background:var(--card);
border:1px solid var(--border);display:grid;place-items:center}
.iconbtn svg{width:19px;height:19px}
nav{position:fixed;left:0;top:0;bottom:0;width:210px;background:var(--card);
border-right:1px solid var(--border);padding:76px 12px 12px;display:flex;
flex-direction:column;gap:4px;z-index:4}
nav button{display:flex;align-items:center;gap:10px;padding:11px 14px;border-radius:12px;
color:var(--muted);text-align:left}
nav button svg{width:19px;height:19px;flex:none}
nav button.on{background:rgba(88,101,242,.14);color:var(--text);font-weight:700}
main{margin-left:210px;padding:4px 18px 40px;max-width:980px}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;
padding:15px;box-shadow:var(--shadow);margin-bottom:14px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px}
.stat{background:var(--card);border:1px solid var(--border);border-radius:16px;
padding:13px 15px;box-shadow:var(--shadow)}
.stat .k{color:var(--muted);font-size:12px;white-space:nowrap}
.stat .v{font-size:20px;font-weight:700;margin-top:2px;white-space:nowrap;
overflow:hidden;text-overflow:ellipsis}
.stat .s{color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden;
text-overflow:ellipsis}
.cardtitle{font-weight:700;white-space:nowrap}
.carddesc{margin:3px 0 11px}
.seg{display:flex;background:var(--bg);border:1px solid var(--border);
border-radius:999px;padding:3px;gap:2px}
.seg button{flex:1;padding:8px;border-radius:999px;color:var(--muted);
white-space:nowrap}
.seg button.on{background:rgba(88,101,242,.18);color:var(--text);font-weight:700}
.row{display:flex;align-items:center;gap:10px}.grow{flex:1;min-width:0}
.muted{color:var(--muted);font-size:13px}
.err{background:rgba(229,72,77,.1);border:1px solid var(--bad);color:var(--bad);
border-radius:14px;padding:13px 15px;margin-bottom:14px}
.btn{border:1px solid var(--border);background:var(--card);border-radius:11px;
padding:7px 14px;font-size:14px;white-space:nowrap;flex:none}
.btn.main{color:var(--text);font-weight:600}
.zapbtn{display:inline-flex;align-items:center;justify-content:center;width:38px;height:38px;padding:0;border-radius:11px;color:var(--muted)}
.zapbtn svg{width:19px;height:19px}
.zapbtn.testing{color:var(--text);animation:zappulse 1s ease-in-out infinite}
@keyframes zappulse{50%{opacity:.35}}
.btn:disabled{opacity:.5}
.ghead{cursor:pointer}
.gname{font-weight:700;font-size:16px;overflow-wrap:anywhere}
.gname .muted{font-weight:400;white-space:nowrap}
.ghead .toggle{flex:none;white-space:nowrap}
.now{color:var(--muted);font-size:13px;overflow-wrap:anywhere}
.nodes{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));
gap:9px;margin-top:13px}
.node{border:1px solid var(--border);border-radius:13px;padding:10px 12px;
text-align:left;display:flex;align-items:center;gap:8px;background:var(--bg)}
.node .main{flex:1;min-width:0;text-align:left;padding:0}
.node .main:disabled{cursor:default;opacity:.75}
.node .nm{overflow-wrap:anywhere;font-size:14px}
.node .sub{color:var(--muted);font-size:12px;overflow-wrap:anywhere;margin-top:2px}
.node.cur{border-color:rgba(88,101,242,.45);background:rgba(88,101,242,.07)}
.node.cur .nm{color:var(--text);font-weight:700}
.tag{font-size:11px;border-radius:999px;padding:0 7px;margin-left:6px;white-space:nowrap;
color:var(--muted);border:1px solid var(--border);vertical-align:1px}
.viewbtn{flex:none;color:var(--muted);border:1px solid var(--border);
border-radius:999px;padding:5px 11px;font-size:13px;font-weight:600}
.card{scroll-margin-top:78px;transition:box-shadow .3s,border-color .3s}
.card.flash{border-color:rgba(88,101,242,.55);box-shadow:0 0 0 3px rgba(88,101,242,.18)}
.badge{font-size:12px;border-radius:999px;padding:1px 8px;flex:none;
background:var(--card);border:1px solid var(--border);color:var(--muted)}
.badge.g{color:var(--good);border-color:var(--good)}
.badge.w{color:var(--warn);border-color:var(--warn)}
.badge.b{color:var(--bad);border-color:var(--bad)}
.badge.t{color:var(--muted);font-weight:600}
.kv{display:flex;justify-content:space-between;gap:14px;padding:9px 0;
border-bottom:1px solid var(--border)}.kv:last-child{border-bottom:none}
.kv>span:first-child{min-width:0;overflow-wrap:anywhere}
.kv .v{flex:1;min-width:0;overflow-wrap:anywhere;text-align:right}
#settings-kv .k{flex:none;white-space:nowrap;color:var(--muted)}
#audit .t{flex:none;white-space:nowrap;color:var(--muted);font-size:13px}
.search{width:100%;padding:11px 14px;border:1px solid var(--border);
border-radius:13px;background:var(--card);color:var(--text);font-size:15px;
outline:none}
.search:focus{border-color:rgba(88,101,242,.55);box-shadow:0 0 0 3px rgba(88,101,242,.15)}
.search::placeholder{color:var(--muted)}
.sortseg{flex:none}
.sortseg button{padding:6px 14px}
.conn{padding:12px 15px}
.conn .host{font-weight:600;overflow-wrap:anywhere}
.conn .chains{font-size:13px;color:var(--muted);overflow-wrap:anywhere;margin-top:2px}
.conn .chains .final{color:var(--text);font-weight:600}
.conn .meta{color:var(--muted);font-size:12px;margin-top:2px}
.conn .meta span{white-space:nowrap}
.conn .traf{white-space:nowrap;font-size:13px;color:var(--muted)}
.btn.danger{color:var(--muted);padding:5px 11px;font-size:13px}
.stat.tap{cursor:pointer}
#toast{position:fixed;left:50%;bottom:96px;transform:translateX(-50%);
background:var(--text);color:var(--bg);padding:10px 18px;border-radius:999px;
opacity:0;pointer-events:none;transition:.25s;z-index:50;max-width:88vw;
text-align:center;font-size:14px}
#toast.show{opacity:.95}
/* 登录/首次设置页：和 Speedo Panel 一样的四场景深色渐变轮换 +
   漂移光球 + 毛玻璃卡片，不随面板主题变色 */
.auth{min-height:100vh;min-height:100dvh;display:flex;align-items:center;justify-content:center;
padding:20px 16px 52px;position:relative;overflow:hidden;color:#eef2fb}
.auth .bg{position:fixed;inset:-6%;opacity:0;transition:opacity 2.2s ease;
animation:drift 26s ease-in-out infinite alternate;pointer-events:none}
.auth .bg.on{opacity:1}
.auth .bg1{background:radial-gradient(60% 50% at 20% 15%,#0ea5a4 0,transparent 60%),radial-gradient(55% 45% at 85% 20%,#2563eb 0,transparent 60%),radial-gradient(70% 60% at 50% 95%,#7c3aed 0,transparent 65%),linear-gradient(160deg,#071224,#0b1b33 55%,#12082b)}
.auth .bg2{background:radial-gradient(55% 45% at 80% 10%,#f59e0b 0,transparent 58%),radial-gradient(60% 50% at 15% 30%,#db2777 0,transparent 60%),radial-gradient(70% 60% at 55% 100%,#4338ca 0,transparent 65%),linear-gradient(155deg,#160a24,#2b1030 55%,#0a1230)}
.auth .bg3{background:radial-gradient(55% 45% at 25% 10%,#22c55e 0,transparent 58%),radial-gradient(60% 50% at 85% 35%,#0891b2 0,transparent 60%),radial-gradient(70% 60% at 45% 100%,#1d4ed8 0,transparent 65%),linear-gradient(165deg,#04181c,#07293a 55%,#081a3d)}
.auth .bg4{background:radial-gradient(55% 45% at 75% 15%,#e11d48 0,transparent 58%),radial-gradient(60% 50% at 15% 25%,#f97316 0,transparent 60%),radial-gradient(70% 60% at 50% 100%,#6d28d9 0,transparent 65%),linear-gradient(150deg,#1c0a18,#2a1033 55%,#0d0a2e)}
@keyframes drift{from{transform:scale(1) translate(0,0)}to{transform:scale(1.08) translate(-1.5%,1.5%)}}
.auth .orb{position:fixed;border-radius:50%;filter:blur(2px);opacity:.5;
animation:float 11s ease-in-out infinite alternate;pointer-events:none}
@keyframes float{from{transform:translateY(0)}to{transform:translateY(-34px)}}
.authcard{position:relative;width:min(360px,100%);padding:32px 28px 24px;
border-radius:26px;background:rgba(13,20,36,.58);
border:1px solid rgba(255,255,255,.16);
box-shadow:0 24px 70px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.14);
backdrop-filter:blur(18px) saturate(1.4);-webkit-backdrop-filter:blur(18px) saturate(1.4)}
.brand{display:flex;align-items:center;gap:13px;margin-bottom:20px}
.brand .logo{width:44px;height:44px;flex:none}
.auth h1{font-size:24px;margin:0;letter-spacing:.3px;white-space:nowrap}
.authsub{color:#aeb9cf;font-size:13px;margin-top:1px}
.authhint{color:#aeb9cf;font-size:13px;margin:-8px 0 16px}
.auth label,.fieldlabel{display:block;font-size:12px;color:var(--muted);
margin:0 0 6px 2px}
.auth label{color:#9fb0ca}
.pwrow{position:relative;margin-bottom:14px}
.pwrow input{width:100%;padding:13px 46px 13px 14px;border:1px solid var(--border);
border-radius:13px;background:var(--bg);color:var(--text);font-size:16px;
outline:none;transition:.2s}
.pwrow input::placeholder{color:var(--muted)}
.pwrow input:focus{border-color:var(--accent);
box-shadow:0 0 0 3px rgba(88,101,242,.22)}
.pwrow input:-webkit-autofill,.pwrow input:-webkit-autofill:hover,
.pwrow input:-webkit-autofill:focus,.pwrow input:-webkit-autofill:active{
-webkit-box-shadow:0 0 0 60px var(--bg) inset!important;
-webkit-text-fill-color:var(--text)!important;caret-color:var(--text);
transition:background-color 9999s ease-in-out 0s}
.auth .pwrow input{background:rgba(8,13,25,.55);color:#eef2fb;
border-color:rgba(255,255,255,.14)}
.auth .pwrow input::placeholder{color:#71809c}
.auth .pwrow input:focus{border-color:#38bdf8;background:rgba(8,13,25,.75);
box-shadow:0 0 0 3px rgba(56,189,248,.22)}
.auth .pwrow input:-webkit-autofill,.auth .pwrow input:-webkit-autofill:hover,
.auth .pwrow input:-webkit-autofill:focus,.auth .pwrow input:-webkit-autofill:active{
-webkit-box-shadow:0 0 0 60px #101a2e inset!important;
-webkit-text-fill-color:#eef2fb!important;caret-color:#eef2fb}
.eye{position:absolute;right:6px;top:50%;transform:translateY(-50%);
padding:8px;color:var(--muted);display:grid;place-items:center;border-radius:9px}
.eye:hover{color:var(--text)}.eye svg{width:19px;height:19px}
.auth .eye{color:#8fa3c4}.auth .eye:hover{color:#eef2fb}
.autherr{color:#fda4af;font-size:13px;min-height:18px;margin-bottom:8px}
.captcharow{display:flex;gap:10px;align-items:stretch;margin-bottom:6px}
.captcharow input{flex:1;min-width:0;padding:13px 14px;border:1px solid rgba(255,255,255,.14);
border-radius:13px;background:rgba(8,13,25,.55);color:#eef2fb;font-size:16px;
letter-spacing:3px;text-transform:uppercase;outline:none;transition:.2s}
.captcharow input::placeholder{color:#71809c;letter-spacing:0;text-transform:none}
.captcharow input:focus{border-color:#38bdf8;background:rgba(8,13,25,.75);
box-shadow:0 0 0 3px rgba(56,189,248,.22)}
.captcharow img{width:132px;height:48px;flex:none;border-radius:10px;cursor:pointer;
border:1px solid rgba(255,255,255,.14)}
.captchahint{color:#71809c;font-size:12px;margin:0 0 12px 2px}
.auditmore{width:100%;margin-top:10px;padding:9px;color:var(--muted)}
.auth .go{width:100%;padding:14px;border:none;border-radius:13px;color:#fff;
font-weight:700;font-size:15px;margin-top:4px;cursor:pointer;
background:linear-gradient(135deg,#06b6d4,#3b82f6 55%,#8b5cf6);
box-shadow:0 10px 26px rgba(59,130,246,.4);transition:.2s}
.auth .go:hover{filter:brightness(1.1);transform:translateY(-1px)}
.auth .go:active{transform:translateY(0)}
.auth .dots{display:flex;gap:7px;justify-content:center;margin-top:20px}
.auth .dots i{width:7px;height:7px;border-radius:50%;cursor:pointer;
background:rgba(255,255,255,.3);transition:.4s}
.auth .dots i.on{background:#fff;width:20px;border-radius:4px}
.authfoot{position:fixed;bottom:18px;left:0;right:0;text-align:center;
color:rgba(255,255,255,.55);font-size:12px;pointer-events:none}
.btn.wide{width:100%;padding:11px}
.pwerr{color:var(--bad);font-size:13px;min-height:18px;margin-bottom:8px}
.aboutbrand{display:flex;align-items:center;gap:12px;margin-bottom:6px}
.aboutbrand .logo{width:38px;height:38px;flex:none}
.aboutbrand .nm{font-weight:700;font-size:17px}
@media (max-width:760px){.auth{padding:20px 16px 36px}}
@media (max-height:560px){.authfoot{display:none}}
@media (prefers-reduced-motion:reduce){
.auth .bg,.auth .orb{animation:none}.auth .bg{transition:none}
.auth .go{transition:none}.auth .go:hover{transform:none}}
.hidden{display:none!important}
label.switch{display:flex;align-items:center;gap:7px;color:var(--muted);
font-size:14px;white-space:nowrap;flex:none}
.navbrand{display:none}.navfoot{display:none}
@media (min-width:761px){
.navfoot{display:block;margin-top:auto;padding:14px 8px 4px}
.navfoot .ver{color:var(--muted);font-size:13px;margin-bottom:10px}
.navfoot button{display:flex;align-items:center;gap:10px;padding:9px 6px;
color:var(--muted);border-radius:10px;width:100%;text-align:left}
.navfoot button:hover{color:var(--text)}
.navfoot button svg{width:19px;height:19px;flex:none}
.navfoot .tools{display:flex;gap:8px;margin-bottom:12px}
.navfoot .tools button{width:38px;height:38px;padding:0;justify-content:center;
background:var(--bg);border:1px solid var(--border);border-radius:12px}
}
@media (min-width:761px){
nav{left:max(0px,calc((100vw - 1240px)/2));padding:20px 12px 12px;
border-left:1px solid var(--border)}
.navbrand{display:flex;align-items:center;gap:10px;padding:2px 8px 18px}
.navbrand svg{width:36px;height:36px;flex:none}
.navbrand b{font-size:16px;white-space:nowrap}
.navbrand span{display:block;color:var(--muted);font-size:12px}
header{display:none}
main{max-width:1240px;margin:0 auto;padding:20px 18px 40px 228px}
.nodes{grid-template-columns:repeat(3,minmax(0,1fr))}
.node{min-height:56px}
.node .nm{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.node .sub{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
}
@media (min-width:1100px){.nodes{grid-template-columns:repeat(4,minmax(0,1fr))}}
@media (max-width:760px){
nav{top:auto;left:12px;right:12px;bottom:calc(10px + env(safe-area-inset-bottom));
width:auto;flex-direction:row;padding:6px;border:1px solid var(--border);
border-radius:999px;box-shadow:0 6px 24px rgba(0,0,0,.18);
background:color-mix(in srgb,var(--card) 82%,transparent);backdrop-filter:blur(14px)}
nav button{flex:1;flex-direction:column;gap:2px;padding:7px 0;font-size:11px;border-radius:999px}
main{margin-left:0;padding:2px 14px 110px}
.stats{grid-template-columns:repeat(2,1fr)}
}
</style>
</head>
<body>
<div id="setup" class="auth hidden">
  <div class="bg bg1 on"></div><div class="bg bg2"></div><div class="bg bg3"></div><div class="bg bg4"></div>
  <div class="orb" style="width:90px;height:90px;left:8%;top:16%;background:radial-gradient(circle at 35% 35%,rgba(255,255,255,.7),rgba(56,189,248,.15) 70%)"></div>
  <div class="orb" style="width:52px;height:52px;right:12%;top:24%;background:radial-gradient(circle at 35% 35%,rgba(255,255,255,.65),rgba(167,139,250,.15) 70%);animation-delay:-4s"></div>
  <div class="orb" style="width:64px;height:64px;right:20%;bottom:14%;background:radial-gradient(circle at 35% 35%,rgba(255,255,255,.6),rgba(45,212,191,.15) 70%);animation-delay:-7s"></div>
  <div class="authcard">
    <div class="brand"><svg class="logo" viewBox="0 0 48 48" aria-hidden="true"><rect x="2" y="2" width="44" height="44" rx="12" fill="#5865f2"/><path d="M14 34 L23 25 L34 14" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="1 5"/><circle cx="14" cy="34" r="4" fill="#fff"/><circle cx="23" cy="25" r="3" fill="#fff" opacity=".75"/><circle cx="34" cy="14" r="4" fill="#fff"/></svg>
      <div><h1>Speedo Clash</h1><div class="authsub">OpenClash 节点管理</div></div></div>
    <div class="authhint">首次使用，先设置面板密码（至少 8 位）。设置好后用这个密码登录。</div>
    <div class="autherr" id="setuperr"></div>
    <label for="setup-pw">设置面板密码</label>
    <div class="pwrow"><input id="setup-pw" type="password" placeholder="至少 8 位" autocomplete="new-password"><button type="button" class="eye" data-eye="setup-pw" aria-label="显示密码" title="显示密码"></button></div>
    <label for="setup-pw2">再输入一次</label>
    <div class="pwrow"><input id="setup-pw2" type="password" placeholder="再输入一次" autocomplete="new-password"><button type="button" class="eye" data-eye="setup-pw2" aria-label="显示密码" title="显示密码"></button></div>
    <button class="go" id="setupbtn">设置密码</button>
    <div class="dots"></div>
  </div>
  <div class="authfoot">Speedo Clash v__VERSION__ · 作者 Speedo</div>
</div>

<div id="login" class="auth hidden">
  <div class="bg bg1 on"></div><div class="bg bg2"></div><div class="bg bg3"></div><div class="bg bg4"></div>
  <div class="orb" style="width:90px;height:90px;left:8%;top:16%;background:radial-gradient(circle at 35% 35%,rgba(255,255,255,.7),rgba(56,189,248,.15) 70%)"></div>
  <div class="orb" style="width:52px;height:52px;right:12%;top:24%;background:radial-gradient(circle at 35% 35%,rgba(255,255,255,.65),rgba(167,139,250,.15) 70%);animation-delay:-4s"></div>
  <div class="orb" style="width:64px;height:64px;right:20%;bottom:14%;background:radial-gradient(circle at 35% 35%,rgba(255,255,255,.6),rgba(45,212,191,.15) 70%);animation-delay:-7s"></div>
  <div class="authcard">
    <div class="brand"><svg class="logo" viewBox="0 0 48 48" aria-hidden="true"><rect x="2" y="2" width="44" height="44" rx="12" fill="#5865f2"/><path d="M14 34 L23 25 L34 14" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="1 5"/><circle cx="14" cy="34" r="4" fill="#fff"/><circle cx="23" cy="25" r="3" fill="#fff" opacity=".75"/><circle cx="34" cy="14" r="4" fill="#fff"/></svg>
      <div><h1>Speedo Clash</h1><div class="authsub">OpenClash 节点管理 · 请登录</div></div></div>
    <div class="autherr" id="loginerr"></div>
    <label for="pw">面板密码</label>
    <div class="pwrow"><input id="pw" type="password" placeholder="面板密码" autocomplete="current-password"><button type="button" class="eye" data-eye="pw" aria-label="显示密码" title="显示密码"></button></div>
    <label for="captcha">验证码</label>
    <div class="captcharow"><input id="captcha" type="text" placeholder="验证码" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="4"><img id="captcha-img" alt="验证码" title="点击刷新验证码"></div>
    <div class="captchahint">看不清？点击验证码图片刷新</div>
    <button class="go" id="loginbtn">登 录</button>
    <div class="dots"></div>
  </div>
  <div class="authfoot">Speedo Clash v__VERSION__ · 作者 Speedo</div>
</div>

<div id="app" class="hidden">
<header>
  <h1>Speedo Clash <span class="ver">v__VERSION__</span></h1>
  <button class="iconbtn" id="refresh" title="刷新"></button>
  <button class="iconbtn" id="theme" title="主题"></button>
</header>
<nav id="nav"></nav>
<main>
  <div id="errbar" class="err hidden"></div>

  <section id="tab-home">
    <div class="stats">
      <div class="stat tap" id="st-conn-card" title="查看连接"><div class="k">连接数</div>
        <div class="v" id="st-conn">—</div><div class="s">点开看连接 ›</div></div>
      <div class="stat"><div class="k">下载速率</div><div class="v" id="st-down">—</div>
        <div class="s" id="st-down-total"></div></div>
      <div class="stat"><div class="k">上传速率</div><div class="v" id="st-up">—</div>
        <div class="s" id="st-up-total"></div></div>
      <div class="stat"><div class="k">控制器</div><div class="v" id="st-ctrl" style="font-size:16px">—</div>
        <div class="s" id="st-ver"></div></div>
    </div>
    <div class="card">
      <div class="cardtitle">运行模式</div>
      <div class="muted carddesc">规则：按规则分流；全局：全部走代理；直连：全部不走代理</div>
      <div class="seg" id="modeseg">
        <button data-mode="rule">规则</button>
        <button data-mode="global">全局</button>
        <button data-mode="direct">直连</button>
      </div>
    </div>
    <div class="card">
      <div class="cardtitle">当前节点</div>
      <div id="home-groups" style="margin-top:8px"></div>
    </div>
  </section>

  <section id="tab-nodes" class="hidden">
    <div class="row" style="margin-bottom:13px">
      <b class="grow">策略组</b>
      <label class="switch"><input type="checkbox" id="sortdelay"> 按延迟排序</label>
    </div>
    <div id="groups"></div>
  </section>

  <section id="tab-conns" class="hidden">
    <div class="row" style="margin-bottom:13px">
      <div class="grow"><div class="cardtitle">连接</div>
        <div class="muted" id="conn-count" style="margin-top:3px">加载中…</div></div>
      <button class="btn danger" id="close-all">断开全部</button>
    </div>
    <div class="row" style="margin-bottom:13px">
      <input class="search grow" id="conn-search" type="search"
        placeholder="搜索域名 / IP / 节点 / 规则">
      <div class="seg sortseg" id="conn-sort">
        <button data-sort="traffic" class="on">流量</button>
        <button data-sort="recent">最近</button>
      </div>
    </div>
    <div id="conn-list"></div>
  </section>

  <section id="tab-settings" class="hidden">
    <div class="card"><div class="cardtitle">连接信息</div><div id="settings-kv" style="margin-top:6px"></div></div>
    <div class="card hidden" id="providers-card">
      <div class="cardtitle">订阅 (provider)</div>
      <div class="muted carddesc">更新会重新拉取订阅内容</div>
      <div id="providers"></div>
    </div>
    <div class="card"><div class="cardtitle">修改密码</div>
      <div class="muted carddesc">修改后其他已登录的设备会被退出，需要用新密码重新登录</div>
      <div id="pw-env-note" class="muted hidden">面板密码由环境变量
        PANEL_PASSWORD 管理，不能在这里修改；请改环境变量后重建容器。</div>
      <div id="pw-form">
        <div class="pwerr" id="pw-err"></div>
        <label class="fieldlabel" for="pw-current">当前密码</label>
        <div class="pwrow"><input id="pw-current" type="password" placeholder="当前密码" autocomplete="current-password"><button type="button" class="eye" data-eye="pw-current" aria-label="显示密码" title="显示密码"></button></div>
        <label class="fieldlabel" for="pw-new">新密码</label>
        <div class="pwrow"><input id="pw-new" type="password" placeholder="至少 8 位" autocomplete="new-password"><button type="button" class="eye" data-eye="pw-new" aria-label="显示密码" title="显示密码"></button></div>
        <label class="fieldlabel" for="pw-new2">再输入一次新密码</label>
        <div class="pwrow"><input id="pw-new2" type="password" placeholder="再输入一次" autocomplete="new-password"><button type="button" class="eye" data-eye="pw-new2" aria-label="显示密码" title="显示密码"></button></div>
        <button class="btn main wide" id="pw-change">修改密码</button>
      </div>
    </div>
    <div class="card"><div class="cardtitle">关于</div>
      <div class="aboutbrand" style="margin-top:10px"><svg class="logo" viewBox="0 0 48 48" aria-hidden="true"><rect x="2" y="2" width="44" height="44" rx="12" fill="#5865f2"/><path d="M14 34 L23 25 L34 14" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="1 5"/><circle cx="14" cy="34" r="4" fill="#fff"/><circle cx="23" cy="25" r="3" fill="#fff" opacity=".75"/><circle cx="34" cy="14" r="4" fill="#fff"/></svg>
        <div><div class="nm">Speedo Clash</div>
        <div class="muted">OpenClash / Mihomo 节点管理面板</div></div></div>
      <div class="kv"><span class="k" style="flex:none;white-space:nowrap;color:var(--muted)">版本</span><span class="v">v__VERSION__</span></div>
      <div class="kv"><span class="k" style="flex:none;white-space:nowrap;color:var(--muted)">作者</span><span class="v">Speedo</span></div>
    </div>
    <div class="card"><div class="cardtitle">最近操作</div><div id="audit" style="margin-top:6px"></div></div>
    <div class="card"><div class="row"><span class="grow">退出登录</span>
      <button class="btn" id="logout">退出</button></div></div>
  </section>
</main>
</div>
<div id="toast"></div>

<script>
"use strict";
const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ICONS={
home:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 11l9-8 9 8"/><path d="M5 10v10h14V10"/></svg>',
nodes:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="5" cy="6" r="2.4"/><circle cx="19" cy="6" r="2.4"/><circle cx="12" cy="18" r="2.4"/><path d="M7 7l3.5 8M17 7l-3.5 8M7.4 6h9.2"/></svg>',
conns:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 7h13"/><path d="M14 3.5L17.5 7 14 10.5"/><path d="M20 17H7"/><path d="M10 13.5L6.5 17 10 20.5"/></svg>',
settings:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1"/></svg>',
sun:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="4"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.6 4.6l1.8 1.8M17.6 17.6l1.8 1.8M19.4 4.6l-1.8 1.8M6.4 17.6l-1.8 1.8"/></svg>',
moon:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5z"/></svg>',
auto:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="4.5" width="18" height="12" rx="2"/><path d="M9 20.5h6M12 16.5v4"/></svg>',
refresh:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 3v5h-5"/></svg>'};
const TABS=[["home","概览"],["nodes","节点"],["conns","连接"],["settings","设置"]];
let groups=[],providers=[],connections=[],openGroups=new Set(),testingGroups=new Set(),delays={},
lastTotals=null,curTab="home",connSort="traffic",connTimer=null;

function toast(msg){const t=$("#toast");t.textContent=msg;t.classList.add("show");
  clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove("show"),2400)}
async function api(path,body){
  const opt={headers:{"X-Speedo-Clash":"1"}};
  if(body!==undefined){opt.method="POST";opt.headers["Content-Type"]="application/json";
    opt.body=JSON.stringify(body)}
  const r=await fetch(path,opt);
  const d=await r.json().catch(()=>({}));
  // 改密码时当前密码不对也返回 401，那不是会话失效，别踢回登录页
  if(r.status===401&&!["/api/login","/api/setup","/api/password"].includes(path)){
    showLogin();throw new Error("未登录")}
  if(!r.ok)throw new Error(d.error||("请求失败 "+r.status));
  return d;
}
function fmtBytes(n){if(n==null)return"—";const u=["B","KB","MB","GB","TB"];let i=0;
  while(n>=1024&&i<u.length-1){n/=1024;i++}return n.toFixed(n>=100?0:1)+" "+u[i]}
function delayBadge(d){
  // 未测过是 undefined 显示 —；测过但超时/失败是 null，单独标「超时」，
  // 别和慢混在一起。颜色按 Mihomo 延迟语义校准：它测的是经代理发一个
  // 完整 HTTP 请求的耗时，不是 TCP ping，几百毫秒属正常。
  if(d===undefined)return '<span class="badge">—</span>';
  if(d===null)return '<span class="badge t">超时</span>';
  const cls=d<=600?"g":d<=1000?"w":"b";
  return `<span class="badge ${cls}">${d} ms</span>`}
function showErr(msg){const e=$("#errbar");
  if(msg){e.textContent=msg;e.classList.remove("hidden")}
  else e.classList.add("hidden")}

// ---------- 主题 ----------
const THEMES=["auto","light","dark"];
function applyTheme(t){
  if(t==="auto")document.documentElement.removeAttribute("data-theme");
  else document.documentElement.dataset.theme=t;
  const ic=ICONS[t==="auto"?"auto":t==="light"?"sun":"moon"];$("#theme").innerHTML=ic;const nt=$("#nav-theme");if(nt)nt.innerHTML=ic;
  localStorage.setItem("sc-theme",t)}
$("#theme").onclick=()=>{
  const cur=localStorage.getItem("sc-theme")||"auto";
  applyTheme(THEMES[(THEMES.indexOf(cur)+1)%3])};
applyTheme(localStorage.getItem("sc-theme")||"auto");
$("#refresh").innerHTML=ICONS.refresh;
$("#refresh").onclick=()=>loadAll(true);

// ---------- 导航 ----------
$("#nav").innerHTML=`<div class="navbrand"><svg viewBox="0 0 48 48" aria-hidden="true"><rect x="2" y="2" width="44" height="44" rx="12" fill="#5865f2"/><path d="M14 34 L23 25 L34 14" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="1 5"/><circle cx="14" cy="34" r="4" fill="#fff"/><circle cx="23" cy="25" r="3" fill="#fff" opacity=".75"/><circle cx="34" cy="14" r="4" fill="#fff"/></svg><div><b>Speedo Clash</b><span>节点管理面板</span></div></div>`+TABS.map(([k,label])=>
  `<button data-tab="${k}">${ICONS[k]}<span>${label}</span></button>`).join("")
  +`<div class="navfoot"><div class="tools"><button id="nav-refresh" title="刷新"></button><button id="nav-theme" title="主题"></button></div>
    <button id="nav-logout"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/></svg><span>退出登录</span></button></div>`;
$("#nav-refresh").innerHTML=ICONS.refresh;$("#nav-refresh").onclick=()=>$("#refresh").click();$("#nav-theme").onclick=()=>$("#theme").click();applyTheme(localStorage.getItem("sc-theme")||"auto");$("#nav-logout").onclick=async()=>{await api("/api/logout",{}).catch(()=>{});showLogin()};
$("#nav").onclick=e=>{
  const b=e.target.closest("button[data-tab]");if(!b)return;
  curTab=b.dataset.tab;
  document.querySelectorAll("#nav button").forEach(x=>
    x.classList.toggle("on",x.dataset.tab===curTab));
  TABS.forEach(([k])=>$("#tab-"+k).classList.toggle("hidden",k!==curTab));
  if(curTab==="settings")loadSettings();
  if(curTab==="conns")loadConnections().catch(e=>toast(e.message));
  syncConnTimer();
};
$("#st-conn-card").onclick=()=>
  document.querySelector('#nav button[data-tab="conns"]').click();
// 连接页自动刷新：只在连接页且页面可见时每 3 秒刷一次
function syncConnTimer(){
  const active=curTab==="conns"&&!document.hidden&&
    !$("#app").classList.contains("hidden");
  if(active&&!connTimer)
    connTimer=setInterval(()=>loadConnections().catch(()=>{}),3000);
  if(!active&&connTimer){clearInterval(connTimer);connTimer=null}
}
document.addEventListener("visibilitychange",syncConnTimer);

// ---------- 首次设置 / 登录 ----------
const SETUP_REQUIRED=__SETUP_REQUIRED__;
const EYE='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/></svg>';
document.querySelectorAll("[data-eye]").forEach(btn=>{
  btn.innerHTML=EYE;
  btn.onclick=()=>{
    const input=document.getElementById(btn.dataset.eye);
    const show=input.type==="password";
    input.type=show?"text":"password";
    btn.innerHTML=show?EYE_OFF:EYE;
    btn.title=show?"隐藏密码":"显示密码";
    btn.setAttribute("aria-label",btn.title);
    input.focus();
  };
});
// 登录/设置页渐变背景：四场景每 7 秒轮换，底部圆点可点选
document.querySelectorAll(".auth").forEach(sec=>{
  const bgs=[...sec.querySelectorAll(".bg")],dotsEl=sec.querySelector(".dots");
  if(!bgs.length||!dotsEl)return;
  let cur=0,timer=null;
  const reduced=matchMedia("(prefers-reduced-motion: reduce)").matches;
  bgs.forEach((_,i)=>{const d=document.createElement("i");
    if(i===0)d.className="on";
    d.onclick=()=>{show(i);restart()};dotsEl.appendChild(d)});
  const dots=[...dotsEl.children];
  function show(i){bgs[cur].classList.remove("on");dots[cur].classList.remove("on");
    cur=i;bgs[cur].classList.add("on");dots[cur].classList.add("on")}
  function restart(){clearInterval(timer);
    if(!reduced)timer=setInterval(()=>show((cur+1)%bgs.length),7000)}
  restart();
});
function showSetup(){$("#app").classList.add("hidden");$("#login").classList.add("hidden");
  $("#setup").classList.remove("hidden");syncConnTimer()}
function refreshCaptcha(){
  $("#captcha").value="";
  $("#captcha-img").src="/api/captcha?t="+Date.now()}
$("#captcha-img").onclick=refreshCaptcha;
function showLogin(){$("#app").classList.add("hidden");$("#setup").classList.add("hidden");
  $("#login").classList.remove("hidden");refreshCaptcha();syncConnTimer()}
function showApp(){$("#login").classList.add("hidden");$("#setup").classList.add("hidden");
  $("#app").classList.remove("hidden");
  document.querySelector('#nav button[data-tab="home"]').click();loadAll()}
async function doLogin(){
  $("#loginerr").textContent="";$("#loginerr").style.color="#fda4af";
  if(!$("#captcha").value.trim()){
    $("#loginerr").textContent="请输入验证码";$("#captcha").focus();return}
  try{await api("/api/login",{password:$("#pw").value,
      captcha:$("#captcha").value.trim()});
    $("#pw").value="";$("#captcha").value="";showApp()}
  catch(e){$("#loginerr").textContent=e.message;refreshCaptcha()}}
$("#loginbtn").onclick=doLogin;
$("#pw").addEventListener("keydown",e=>{if(e.key==="Enter")doLogin()});
$("#captcha").addEventListener("keydown",e=>{if(e.key==="Enter")doLogin()});
async function doSetup(){
  const pw=$("#setup-pw").value,pw2=$("#setup-pw2").value;
  $("#setuperr").textContent="";
  if(pw.length<8){$("#setuperr").textContent="密码至少 8 位";return}
  if(pw!==pw2){$("#setuperr").textContent="两次输入的密码不一致";return}
  try{
    await api("/api/setup",{password:pw,confirm_password:pw2});
    $("#setup-pw").value="";$("#setup-pw2").value="";
    showLogin();$("#loginerr").style.color="#4ade80";
    $("#loginerr").textContent="密码设置成功，请登录";
  }catch(e){$("#setuperr").textContent=e.message}}
$("#setupbtn").onclick=doSetup;
$("#setup-pw2").addEventListener("keydown",e=>{if(e.key==="Enter")doSetup()});
$("#logout").onclick=async()=>{await api("/api/logout",{}).catch(()=>{});showLogin()};

// ---------- 数据 ----------
async function loadOverview(){
  const d=await api("/api/overview");
  if(!d.controller_ok){showErr(d.error);$("#st-ctrl").textContent="连不上";
    $("#st-ver").textContent="";return}
  showErr("");
  $("#st-ctrl").textContent="正常";
  $("#st-ver").textContent=d.version?("Mihomo "+d.version):"";
  $("#st-conn").textContent=d.connections??"—";
  $("#st-down-total").textContent="累计 "+fmtBytes(d.download_total);
  $("#st-up-total").textContent="累计 "+fmtBytes(d.upload_total);
  const now=Date.now();
  if(lastTotals&&d.download_total!=null){
    const dt=(now-lastTotals.t)/1000;
    if(dt>0.5){
      $("#st-down").textContent=fmtBytes(Math.max(0,(d.download_total-lastTotals.down)/dt))+"/s";
      $("#st-up").textContent=fmtBytes(Math.max(0,(d.upload_total-lastTotals.up)/dt))+"/s";
    }
  }
  lastTotals={t:now,down:d.download_total||0,up:d.upload_total||0};
  document.querySelectorAll("#modeseg button").forEach(b=>
    b.classList.toggle("on",b.dataset.mode===d.mode));
}
async function loadGroups(){
  const d=await api("/api/proxies");
  groups=d.groups;
  groups.forEach(g=>g.nodes.forEach(n=>{
    if(delays[n.name]==null&&n.delay!=null)delays[n.name]=n.delay}));
  renderGroups();renderHomeGroups();
}
async function loadProviders(){
  const d=await api("/api/providers");
  providers=d.providers;renderProviders();
}
async function loadAll(manual){
  try{await loadOverview()}catch(e){if(e.message!=="未登录")showErr(e.message)}
  try{await loadGroups()}
  catch(e){if(e.message!=="未登录")showErr(e.message)}
  if(curTab==="conns")loadConnections().catch(()=>{});
  if(curTab==="settings")loadSettings();
  if(manual)toast("已刷新");
}
setInterval(()=>{if(!$("#app").classList.contains("hidden")&&curTab==="home")
  loadOverview().catch(()=>{})},2000);

function nowText(g){
  if(!g.now)return"—";
  return g.final&&g.final!==g.now?g.now+" → "+g.final:g.now}
function renderHomeGroups(){
  $("#home-groups").innerHTML=groups.length?groups.map(g=>
    `<div class="kv"><span>${esc(g.name)}</span>
     <span class="v now">${esc(nowText(g))}</span></div>`).join("")
    :'<div class="muted">没有策略组</div>';
}
function sortedNodes(g){
  const ns=[...g.nodes];
  if($("#sortdelay").checked)
    ns.sort((a,b)=>(delays[a.name]??1e9)-(delays[b.name]??1e9));
  return ns;
}
function renderGroups(){
  $("#groups").innerHTML=groups.length?groups.map((g,gi)=>{
    const open=openGroups.has(g.name);
    const hasGroup=g.nodes.some(n=>n.is_group);
    return `<div class="card" data-card="${gi}">
    <div class="row ghead" data-g="${gi}">
      <div class="grow"><div class="gname">${esc(g.name)}
        <span class="muted">${esc(g.type)} · ${g.nodes.length} 个${hasGroup?"成员":"节点"}</span></div>
        <div class="now">当前：${esc(nowText(g))}</div></div>
      <button class="btn zapbtn ${testingGroups.has(g.name)?"testing":""}" data-test="${gi}" title="测延迟" aria-label="测延迟" ${testingGroups.has(g.name)?"disabled":""}><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M13 2 4.5 13.5H11L9.5 22 19 10h-6.5L13 2z"/></svg></button>
      <span class="muted toggle">${open?"收起":"展开"}</span>
    </div>
    ${open?`<div class="nodes">${sortedNodes(g).map(n=>
      `<div class="node ${n.name===g.now?"cur":""}">
        <button class="main" data-switch="${gi}" data-node="${esc(n.name)}"
          ${n.is_group?'data-group-member="1"':""} ${g.switchable?"":"disabled"}>
          <span class="nm">${esc(n.name)}${n.is_group?'<span class="tag">策略组</span>':""}</span>
          ${n.is_group?`<div class="sub">当前：${esc(n.now||"—")}${n.final&&n.final!==n.now?" → "+esc(n.final):""}${n.node_count!=null?" · "+n.node_count+" 个成员":""}</div>`:""}
        </button>
        ${delayBadge(delays[n.name])}
        ${n.is_group?`<button class="viewbtn" data-view="${esc(n.name)}">查看 ›</button>`:""}
      </div>`).join("")}</div>
      ${g.switchable?"":'<div class="muted" style="margin-top:9px">该组为自动选择，不能手动切换；点成员右侧「查看」可进入嵌套的策略组</div>'}`
      :""}
    </div>`}).join("")
    :'<div class="card muted">没有策略组。确认 OpenClash 已启动且配置里有策略组。</div>';
}
function jumpToGroup(name){
  const gi=groups.findIndex(g=>g.name===name);
  if(gi<0){toast("找不到策略组："+name);return}
  openGroups.add(name);renderGroups();
  const card=document.querySelector(`[data-card="${gi}"]`);
  if(!card)return;
  card.scrollIntoView({behavior:"smooth",block:"start"});
  card.classList.add("flash");
  setTimeout(()=>card.classList.remove("flash"),1600);
}
$("#sortdelay").onchange=renderGroups;
$("#groups").onclick=async e=>{
  const view=e.target.closest("[data-view]");
  if(view){e.stopPropagation();jumpToGroup(view.dataset.view);return}
  const test=e.target.closest("[data-test]");
  if(test){e.stopPropagation();testGroup(groups[+test.dataset.test],test);return}
  const sw=e.target.closest("[data-switch]");
  if(sw){
    const g=groups[+sw.dataset.switch];
    // 已选中的嵌套策略组再点一次 = 进入它看里面的节点
    if(sw.dataset.groupMember&&sw.dataset.node===g.now)
      jumpToGroup(sw.dataset.node);
    else switchNode(g,sw.dataset.node);
    return}
  const head=e.target.closest("[data-g]");
  if(head){const name=groups[+head.dataset.g].name;
    openGroups.has(name)?openGroups.delete(name):openGroups.add(name);
    renderGroups()}
};
async function switchNode(g,name){
  if(name===g.now)return;
  try{await api("/api/switch",{group:g.name,name});
    await loadGroups();  // 重新拉取，嵌套组的最终节点一并刷新
    const ng=groups.find(x=>x.name===g.name);
    toast("已切换："+g.name+" → "+(ng?nowText(ng):name))}
  catch(e){toast(e.message)}
}
async function testGroup(g,btn){
  testingGroups.add(g.name);
  openGroups.add(g.name);renderGroups();
  const queue=[...g.nodes];
  async function worker(){
    while(queue.length){
      const n=queue.shift();
      try{const d=await api("/api/delay",{name:n.name});delays[n.name]=d.delay}
      catch(e){delays[n.name]=null}
      renderGroups();
    }
  }
  await Promise.all([worker(),worker(),worker(),worker(),worker()]);
  testingGroups.delete(g.name);renderGroups();
  toast(g.name+" 测速完成");
}
$("#modeseg").onclick=async e=>{
  const b=e.target.closest("button[data-mode]");if(!b)return;
  const mode=b.dataset.mode;
  if(mode!=="rule"&&!confirm(mode==="global"
      ?"切到全局模式后，所有流量都走代理，确定？"
      :"切到直连模式后，所有流量都不走代理，确定？"))return;
  try{await api("/api/mode",{mode});toast("已切到"+b.textContent+"模式");loadOverview()}
  catch(err){toast(err.message)}
};
// ---------- 连接 ----------
async function loadConnections(){
  const d=await api("/api/connections");
  connections=d.connections||[];
  renderConnections();
}
function fmtDur(start){
  const t=Date.parse(start);if(!t)return"";
  let s=Math.max(0,Math.floor((Date.now()-t)/1000));
  if(s<60)return s+" 秒";
  if(s<3600)return Math.floor(s/60)+" 分钟";
  if(s<86400)return Math.floor(s/3600)+" 小时 "+Math.floor(s%3600/60)+" 分";
  return Math.floor(s/86400)+" 天 "+Math.floor(s%86400/3600)+" 小时";
}
function renderConnections(){
  const q=$("#conn-search").value.trim().toLowerCase();
  let list=connections.filter(c=>!q||
    [c.host,c.destinationIP,c.sourceIP,c.rule,c.rulePayload,c.network,c.type,
     ...(c.chains||[])].join(" ").toLowerCase().includes(q));
  list=[...list].sort((a,b)=>connSort==="recent"
    ?String(b.start).localeCompare(String(a.start))
    :(b.upload+b.download)-(a.upload+a.download));
  $("#conn-count").textContent="共 "+connections.length+" 条连接"+
    (q?"，筛选出 "+list.length+" 条":"")+" · 每 3 秒自动刷新";
  $("#conn-list").innerHTML=list.length?list.map(c=>{
    const dest=(c.host||c.destinationIP||"—")+
      (c.destinationPort?":"+c.destinationPort:"");
    const chains=[...(c.chains||[])].reverse();
    const chainHtml=chains.map((n,i)=>i===chains.length-1
      ?`<span class="final">${esc(n)}</span>`:esc(n)).join(" → ");
    const meta=[c.sourceIP,c.network,c.type,
      [c.rule,c.rulePayload].filter(Boolean).join(" "),
      fmtDur(c.start)?"已连接 "+fmtDur(c.start):""]
      .filter(Boolean).map(s=>`<span>${esc(s)}</span>`).join(" · ");
    return `<div class="card conn"><div class="row">
      <div class="grow"><div class="host">${esc(dest)}</div>
        ${chainHtml?`<div class="chains">${chainHtml}</div>`:""}
        <div class="meta">${meta}</div></div>
      <div style="text-align:right;flex:none">
        <div class="traf">↑ ${fmtBytes(c.upload)} ↓ ${fmtBytes(c.download)}</div>
        <button class="btn danger" data-close="${esc(c.id)}"
          style="margin-top:7px">断开</button></div>
    </div></div>`}).join("")
    :`<div class="card muted">${connections.length
      ?"没有符合搜索的连接。":"当前没有连接。"}</div>`;
}
$("#conn-search").addEventListener("input",renderConnections);
$("#conn-sort").onclick=e=>{
  const b=e.target.closest("button[data-sort]");if(!b)return;
  connSort=b.dataset.sort;
  document.querySelectorAll("#conn-sort button").forEach(x=>
    x.classList.toggle("on",x.dataset.sort===connSort));
  renderConnections();
};
$("#conn-list").onclick=async e=>{
  const b=e.target.closest("[data-close]");if(!b)return;
  const c=connections.find(x=>x.id===b.dataset.close);
  if(!confirm("断开这条连接？\n"+(c?(c.host||c.destinationIP):"")))return;
  b.disabled=true;
  try{await api("/api/connections/close",{id:b.dataset.close});
    toast("已断开");await loadConnections()}
  catch(err){toast(err.message);b.disabled=false}
};
$("#close-all").onclick=async()=>{
  if(!connections.length){toast("当前没有连接");return}
  if(!confirm("断开全部 "+connections.length+" 条连接？正在用的连接会中断，"
    +"App 一般会自动重连。"))return;
  try{const d=await api("/api/connections/close",{all:true});
    toast("已断开 "+(d.count??"全部")+" 条连接");await loadConnections()}
  catch(err){toast(err.message)}
};

// ---------- 订阅（provider，仅有真实 provider 时出现在设置页） ----------
function renderProviders(){
  // 整份订阅文件类配置没有 provider，这块就完全不出现
  $("#providers-card").classList.toggle("hidden",!providers.length);
  $("#providers").innerHTML=providers.map((p,i)=>
    `<div class="kv"><span><b>${esc(p.name)}</b>
      <div class="muted">${p.node_count} 个节点 · 上次更新 ${esc((p.updated_at||"").replace("T"," ").slice(0,19)||"未知")}</div></span>
      <button class="btn main" data-upd="${i}">更新订阅</button>
    </div>`).join("");
}
$("#providers").onclick=async e=>{
  const b=e.target.closest("[data-upd]");if(!b)return;
  const p=providers[+b.dataset.upd];
  b.disabled=true;b.textContent="更新中…";
  try{await api("/api/provider-update",{name:p.name});
    toast(p.name+" 更新完成");await loadProviders();await loadGroups()}
  catch(err){toast(err.message);b.disabled=false;b.textContent="更新订阅"}
};
let auditItems=[],auditExpanded=false;
function renderAudit(){
  const names={switch:"切换节点",mode:"切换模式","provider-update":"更新订阅",
    setup:"首次设置密码","close-connection":"断开连接",
    "close-connections":"断开全部连接","password-change":"修改密码"};
  if(!auditItems.length){
    $("#audit").innerHTML='<div class="muted">还没有操作记录</div>';return}
  // 默认只显示最近 5 条（手机一屏），展开最多 50 条
  const shown=auditExpanded?auditItems.slice(0,50):auditItems.slice(0,5);
  $("#audit").innerHTML=shown.map(a=>
    `<div class="kv"><span class="t">${esc(a.time)}</span><span class="v">${esc(names[a.action]||a.action)}
     ${esc(a.group?a.group+" → "+a.node:(a.mode||a.provider||
       (a.count!=null?a.count+" 条":"")))}</span></div>`).join("")
    +(auditItems.length>5
      ?`<button class="btn auditmore" id="audit-more">${auditExpanded
        ?"收起":"展开全部（共 "+auditItems.length+" 条）"}</button>`:"");
  const more=$("#audit-more");
  if(more)more.onclick=()=>{auditExpanded=!auditExpanded;renderAudit()};
}
async function loadSettings(){
  try{
    const d=await api("/api/settings");
    $("#settings-kv").innerHTML=
      `<div class="kv"><span class="k">控制器地址</span><span class="v">${esc(d.mihomo_url)}</span></div>
       <div class="kv"><span class="k">Secret</span><span class="v">${d.secret_set?"已设置":"未设置"}</span></div>
       <div class="kv"><span class="k">面板密码</span><span class="v">${d.password_source==="env"?"环境变量":"首次设置"}</span></div>
       <div class="kv"><span class="k">面板版本</span><span class="v">v${esc(d.version)}</span></div>`;
    // env 管理密码时改密码表单换成说明（后端也会拒绝）
    const envPw=d.password_source==="env";
    $("#pw-form").classList.toggle("hidden",envPw);
    $("#pw-env-note").classList.toggle("hidden",!envPw);
    auditItems=d.audit;auditExpanded=false;renderAudit();
  }catch(e){toast(e.message)}
  // 订阅区只在有真实 provider 时出现，打开设置页时才拉
  try{await loadProviders()}
  catch(e){providers=[];renderProviders()}
}

$("#pw-change").onclick=async()=>{
  const cur=$("#pw-current").value,nw=$("#pw-new").value,nw2=$("#pw-new2").value;
  const err=$("#pw-err");err.textContent="";
  if(!cur){err.textContent="请输入当前密码";return}
  if(nw.length<8){err.textContent="新密码至少 8 位";return}
  if(nw!==nw2){err.textContent="两次输入的新密码不一致";return}
  if(nw===cur){err.textContent="新密码不能和当前密码相同";return}
  const btn=$("#pw-change");btn.disabled=true;
  try{
    await api("/api/password",{current_password:cur,new_password:nw,
      confirm_password:nw2});
    $("#pw-current").value="";$("#pw-new").value="";$("#pw-new2").value="";
    toast("密码已修改，其他设备需用新密码重新登录");
    loadSettings();
  }catch(e){err.textContent=e.message}
  btn.disabled=false;
};

// 启动：首次设置模式直接显示设置页，否则探一次登录状态
if(SETUP_REQUIRED)showSetup();
else api("/api/overview").then(()=>showApp()).catch(e=>{
  if(e.message==="未登录")showLogin();else{showApp()}});
</script>
</body>
</html>
"""


def main():
    print("Speedo Clash v%s 监听 :%d，控制器 %s" % (VERSION, PORT, MIHOMO_URL))
    if setup_required():
        print("尚未设置面板密码：请在局域网内打开面板完成首次设置。")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
