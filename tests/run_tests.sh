#!/usr/bin/env bash
# 本地集成测试：mock Mihomo + 面板，用 curl 验证主要路径。
set -u
cd "$(dirname "$0")/.."
MOCK_PORT=19090 PANEL_PORT=18091 SETUP_PORT=18093 PROXY_PORT=18094 PROXY_SETUP_PORT=18095
DATA=$(mktemp -d)
JAR=$(mktemp)
DATA2=$(mktemp -d)
JAR2=$(mktemp)
DATA3=$(mktemp -d)
JAR3=$(mktemp)
DATA4=$(mktemp -d)
SETUP_PID="" PROXY_PID=""
PASS=0 FAIL=0
ok(){ if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "PASS $3"; else FAIL=$((FAIL+1)); echo "FAIL $3 (got=$1 want=$2)"; fi }
contains(){ case "$1" in *"$2"*) PASS=$((PASS+1)); echo "PASS $3";; *) FAIL=$((FAIL+1)); echo "FAIL $3 (missing: $2)";; esac }
# write_jar：按服务端同样的签名方式造会话 cookie（测试夹具，不是产品后门），
# 用于改密后旧会话失效等需要指定密码版本号的场景；普通登录走真实接口。
write_jar(){ python3 - "$1" "$2" "${3:-0}" <<'PYEOF'
import hashlib, hmac, sys, time
data, jar, ver = sys.argv[1], sys.argv[2], sys.argv[3]
key = open(data + "/session.key", "rb").read().strip()
payload = "%d.%s" % (int(time.time()) + 7 * 86400, ver)
sig = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()
open(jar, "w").write("# Netscape HTTP Cookie File\n"
    "127.0.0.1\tFALSE\t/\tFALSE\t%d\tsc_session\t%s.%s\n"
    % (int(time.time()) + 7 * 86400, payload, sig))
PYEOF
}
seed_password(){ python3 - "$1" "$2" <<'PYEOF'
import hashlib, secrets, sys
salt = secrets.token_bytes(16)
digest = hashlib.pbkdf2_hmac("sha256", sys.argv[2].encode(), salt, 600000)
open(sys.argv[1] + "/password.hash", "w").write(
    "pbkdf2_sha256$600000$%s$%s\n" % (salt.hex(), digest.hex()))
PYEOF
}

python3 tests/mock_mihomo.py $MOCK_PORT & MOCK_PID=$!
MIHOMO_URL=http://127.0.0.1:$MOCK_PORT MIHOMO_SECRET=test-secret \
  PANEL_PASSWORD=test-pass PORT=$PANEL_PORT DATA_DIR=$DATA \
  python3 server.py & PANEL_PID=$!
trap 'kill $MOCK_PID $PANEL_PID $SETUP_PID $PROXY_PID 2>/dev/null; rm -rf $DATA $JAR $DATA2 $JAR2 $DATA3 $JAR3 $DATA4' EXIT
sleep 1
B=http://127.0.0.1:$PANEL_PORT
H='-H X-Speedo-Clash:1'

ok "$(curl -s $B/health)" '{"status": "ok", "version": "0.1.6"}' "health"
ok "$(curl -s -o /dev/null -w %{http_code} $B/api/proxies)" 401 "unauth proxies 401"
ok "$(curl -s -o /dev/null -w %{http_code} $B/api/connections)" 401 "unauth connections 401"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"all":true}' $B/api/connections/close)" 401 "unauth close connections 401"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST -d '{"password":"test-pass"}' $B/api/login)" 403 "login without CSRF header 403"
# 登录只验密码、无验证码：错密码 401，对密码 200 并下发会话 cookie
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"wrong"}' $B/api/login)" 401 "login wrong password 401"
ok "$(curl -s -c $JAR -o /dev/null -w %{http_code} -X POST $H -d '{"password":"test-pass"}' $B/api/login)" 200 "login correct password 200"
contains "$(curl -s -b $JAR $B/api/proxies)" '🚀 节点选择' "proxies after real login"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} $B/api/captcha)" 404 "captcha endpoint gone 404"
contains "$(curl -s $B/)" 'class="authcard"' "login page auth card"
contains "$(curl -s $B/)" 'data-eye="pw"' "login page eye toggle"
case "$(curl -s $B/)" in *captcha*|*验证码*) FAIL=$((FAIL+1)); echo "FAIL login page still has captcha";; *) PASS=$((PASS+1)); echo "PASS login page no captcha";; esac
contains "$(curl -s $B/)" '展开全部（共 ' "audit expand button text"
contains "$(curl -s $B/)" 'auditItems.slice(0,5)' "audit default 5"
contains "$(curl -s $B/)" 'auditItems.slice(0,50)' "audit expanded 50"
contains "$(curl -s $B/)" 'OpenClash 节点管理 · 请登录' "login page subtitle"
contains "$(curl -s $B/)" 'Speedo Clash v0.1.6 · 作者 Speedo' "login page version footer"
contains "$(curl -s $B/)" 'class="bg bg1 on"' "login gradient scene 1"
contains "$(curl -s $B/)" 'class="bg bg4"' "login gradient scene 4"
contains "$(curl -s $B/)" 'class="orb"' "login floating orbs"
contains "$(curl -s $B/)" 'class="dots"' "login gradient dots"
contains "$(curl -s $B/)" 'backdrop-filter:blur(18px)' "login glass card"
contains "$(curl -s $B/)" 'prefers-reduced-motion' "login reduced motion"
contains "$(curl -s $B/)" 'id="pw-current"' "settings change password form"
contains "$(curl -s $B/)" 'data-eye="pw-new"' "settings new password eye"
contains "$(curl -s $B/)" 'OpenClash / Mihomo 节点管理面板' "about card description"
contains "$(curl -s $B/)" 'cardtitle">关于' "about card title"
contains "$(curl -s $B/)" 'cardtitle">运行模式' "mode card title own line"
# TRUST_PROXY 关（默认）：X-Forwarded-Proto=https 也不加 Secure，局域网 HTTP 照常
HDRS=$(curl -s -D - -o /dev/null -X POST $H -H 'X-Forwarded-Proto: https' -d '{"password":"test-pass"}' $B/api/login)
case "$HDRS" in *Secure*) FAIL=$((FAIL+1)); echo "FAIL cookie Secure without trust proxy";; *"sc_session="*) PASS=$((PASS+1)); echo "PASS cookie no Secure without trust proxy";; *) FAIL=$((FAIL+1)); echo "FAIL cookie missing without trust proxy";; esac
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"another-pass","confirm_password":"another-pass"}' $B/api/setup)" 409 "setup closed when env password set"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"current_password":"test-pass","new_password":"new-pass-123","confirm_password":"new-pass-123"}' $B/api/password)" 401 "change password unauth 401"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST -d '{"current_password":"test-pass","new_password":"new-pass-123","confirm_password":"new-pass-123"}' $B/api/password)" 403 "change password without CSRF header 403"
contains "$(curl -s -b $JAR -X POST $H -d '{"current_password":"test-pass","new_password":"new-pass-123","confirm_password":"new-pass-123"}' $B/api/password)" 'PANEL_PASSWORD' "env password change refused"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST $H -d '{"current_password":"test-pass","new_password":"new-pass-123","confirm_password":"new-pass-123"}' $B/api/password)" 400 "env password change refused 400"
contains "$(curl -s -b $JAR $B/api/overview)" '"controller_ok": true' "overview controller ok"
contains "$(curl -s -b $JAR $B/api/overview)" '"mode": "rule"' "overview mode"
contains "$(curl -s -b $JAR $B/api/proxies)" '🚀 节点选择' "proxies emoji group"
contains "$(curl -s -b $JAR $B/api/proxies)" '"switchable": false' "URLTest not switchable"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST $H -d '{"group":"🚀 节点选择","name":"🇯🇵 日本 01"}' $B/api/switch)" 200 "switch ok"
contains "$(curl -s -b $JAR $B/api/proxies)" '"now": "🇯🇵 日本 01"' "switch reflected"
# 嵌套策略组：成员标记/子组当前选择/最终节点解析/循环防环
curl -s -b $JAR $B/api/proxies > $DATA/proxies.json
python3 - "$DATA/proxies.json" <<'PYEOF'
import json, sys
groups = {g["name"]: g for g in json.load(open(sys.argv[1]))["groups"]}
parent = groups["⚓ 其他流量"]
assert parent["now"] == "👉 手动选择", parent
assert parent["final"] == "🇭🇰 香港 01", parent  # 父组最终落到真实节点
members = {n["name"]: n for n in parent["nodes"]}
child = members["👉 手动选择"]
assert child["is_group"] is True and child["type"] == "Selector", child
assert child["now"] == "🇭🇰 香港 01" and child["final"] is None, child
assert child["node_count"] == 4, child
direct = members["🚀 直接连接"]
assert direct["is_group"] is True and direct["now"] == "DIRECT", direct
manual = {n["name"]: n for n in groups["👉 手动选择"]["nodes"]}
assert manual["🇭🇰 香港 01"]["is_group"] is False, manual
auto = manual["♻️ 自动选择"]  # 嵌套的 URLTest
assert auto["is_group"] is True and auto["type"] == "URLTest", auto
assert auto["now"] == "🇭🇰 香港 01", auto
assert groups["GLOBAL"]["final"] is None  # now 已是最终节点时不给 final
assert groups["🔁 循环组A"]["final"] is None  # 循环引用不死循环
print("nested assertions ok")
PYEOF
ok "$?" 0 "nested groups api (is_group/now/final/cycle)"
contains "$(curl -s $B/)" 'data-view' "frontend nested group view button"
contains "$(curl -s $B/)" 'jumpToGroup' "frontend jump to nested group"
contains "$(curl -s -b $JAR -X POST $H -d '{"name":"🇭🇰 香港 01"}' $B/api/delay)" '"delay": 38' "delay"
contains "$(curl -s -b $JAR -X POST $H -d '{"name":"DIRECT"}' $B/api/delay)" '"delay": null' "delay timeout -> null"
contains "$(curl -s $B/)" 'd<=600?"g":d<=1000?"w":"b"' "delay badge thresholds 600/1000"
contains "$(curl -s $B/)" 'badge t">超时' "delay timeout badge distinct"
contains "$(grep DELAY_TEST_URL -A1 server.py)" 'http://www.gstatic.com/generate_204' "default delay test url http"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST $H -d '{"mode":"bogus"}' $B/api/mode)" 400 "bad mode 400"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST $H -d '{"mode":"global"}' $B/api/mode)" 200 "mode global ok"
contains "$(curl -s -b $JAR $B/api/providers)" '机场订阅A' "providers list"
case "$(curl -s -b $JAR $B/api/providers)" in *Compatible*) FAIL=$((FAIL+1)); echo "FAIL compatible filtered";; *) PASS=$((PASS+1)); echo "PASS compatible filtered";; esac
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST $H -d '{"name":"机场订阅A"}' $B/api/provider-update)" 200 "provider update ok"
# 连接页：导航是「连接」不是「订阅」，订阅区在设置页且默认隐藏（有 provider 才显示）
contains "$(curl -s $B/)" '["conns","连接"]' "nav has connections tab"
case "$(curl -s $B/)" in *'["subs","订阅"]'*) FAIL=$((FAIL+1)); echo "FAIL nav still has subs tab";; *) PASS=$((PASS+1)); echo "PASS nav no subs tab";; esac
contains "$(curl -s $B/)" 'id="tab-conns"' "connections page section"
contains "$(curl -s $B/)" 'id="providers-card"' "providers section in settings"
contains "$(curl -s $B/)" 'class="card hidden" id="providers-card"' "providers section hidden by default"
contains "$(curl -s $B/)" '订阅 (provider)' "providers section title"
contains "$(curl -s $B/)" 'toggle("hidden",!providers.length)' "providers section conditional"
# 连接列表：字段裁剪（不透传 metadata/extraField）、计数与累计
curl -s -b $JAR $B/api/connections > $DATA/connections.json
python3 - "$DATA/connections.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["count"] == 3 and len(d["connections"]) == 3, d
assert d["upload_total"] == 12345678 and d["download_total"] == 987654321, d
c = d["connections"][0]
assert set(c) == {"id", "host", "destinationIP", "destinationPort",
                  "sourceIP", "network", "type", "rule", "rulePayload",
                  "chains", "upload", "download", "start"}, c
assert c["host"] == "www.youtube.com" and c["destinationPort"] == "443", c
assert c["sourceIP"] == "192.168.1.50" and c["network"] == "tcp", c
assert c["chains"][-1] == "🇭🇰 香港 01" and c["rule"] == "DomainSuffix", c
assert c["rulePayload"] == "youtube.com" and c["download"] == 5242880, c
print("connections assertions ok")
PYEOF
ok "$?" 0 "connections list trimmed"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST $H -d '{"id":"../configs"}' $B/api/connections/close)" 400 "close invalid id traversal 400"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST $H -d '{"id":"a/b"}' $B/api/connections/close)" 400 "close invalid id slash 400"
ok "$(curl -s -b $JAR -o /dev/null -w %{http_code} -X POST -d '{"all":true}' $B/api/connections/close)" 403 "close without CSRF header 403"
contains "$(curl -s -b $JAR -X POST $H -d '{"id":"11111111-1111-4111-8111-111111111111"}' $B/api/connections/close)" '"count": 1' "close single ok"
contains "$(curl -s -b $JAR $B/api/connections)" '"count": 2' "close single reflected"
contains "$(curl -s -b $JAR -X POST $H -d '{"all":true}' $B/api/connections/close)" '"count": 2' "close all ok with count"
contains "$(curl -s -b $JAR $B/api/connections)" '"count": 0' "close all reflected"
contains "$(curl -s http://127.0.0.1:$MOCK_PORT/__calls)" 'DELETE' "mock received connection deletes"
contains "$(curl -s -b $JAR $B/api/settings)" '"secret_set": true' "settings secret_set"
curl -s -b $JAR $B/api/settings > $DATA/settings.json
python3 - "$DATA/settings.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert isinstance(d["audit"], list) and len(d["audit"]) <= 50, d["audit"]
print("audit cap ok")
PYEOF
ok "$?" 0 "settings audit capped at 50"
case "$(curl -s -b $JAR $B/api/settings)" in *test-secret*) FAIL=$((FAIL+1)); echo "FAIL secret leaked";; *) PASS=$((PASS+1)); echo "PASS secret not leaked";; esac
contains "$(curl -s http://127.0.0.1:$MOCK_PORT/__calls)" '节点选择' "mock received switch"
contains "$(cat $DATA/audit.log)" '"action": "switch"' "audit log switch"
contains "$(cat $DATA/audit.log)" '"action": "close-connection"' "audit log close single"
contains "$(cat $DATA/audit.log)" '"action": "close-connections"' "audit log close all"
case "$(cat $DATA/audit.log)" in *test-secret*|*test-pass*) FAIL=$((FAIL+1)); echo "FAIL audit leaked secret";; *) PASS=$((PASS+1)); echo "PASS audit no secret";; esac
# 首次设置模式：不设 PANEL_PASSWORD、空数据目录
env -u PANEL_PASSWORD MIHOMO_URL=http://127.0.0.1:$MOCK_PORT \
  MIHOMO_SECRET=test-secret PORT=$SETUP_PORT DATA_DIR=$DATA2 \
  python3 server.py & SETUP_PID=$!
sleep 1
S=http://127.0.0.1:$SETUP_PORT
contains "$(curl -s $S/)" 'SETUP_REQUIRED=true' "setup mode page flag"
contains "$(curl -s $S/)" '首次使用，先设置面板密码' "setup page shown"
ok "$(curl -s $S/health)" '{"status": "ok", "version": "0.1.6"}' "setup mode health ok"
ok "$(curl -s -o /dev/null -w %{http_code} $S/api/proxies)" 401 "setup mode proxies 401"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"whatever1"}' $S/api/login)" 401 "setup mode login 401"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"short","confirm_password":"short"}' $S/api/setup)" 400 "setup short password 400"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"long-enough-1","confirm_password":"long-enough-2"}' $S/api/setup)" 400 "setup mismatch 400"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -H 'X-Forwarded-For: 203.0.113.9' -d '{"password":"setup-pass-123","confirm_password":"setup-pass-123"}' $S/api/setup)" 403 "setup via proxy header 403"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"setup-pass-123","confirm_password":"setup-pass-123"}' $S/api/setup)" 200 "setup from loopback ok"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"second-pass-123","confirm_password":"second-pass-123"}' $S/api/setup)" 409 "second setup refused 409"
contains "$(curl -s $S/)" 'SETUP_REQUIRED=false' "setup flag off after setup"
ok "$(stat -c %a $DATA2/password.hash)" 600 "password hash perms 600"
case "$(cat $DATA2/password.hash)" in *setup-pass-123*) FAIL=$((FAIL+1)); echo "FAIL plaintext in hash file";; *) PASS=$((PASS+1)); echo "PASS no plaintext in hash file";; esac
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"wrong-pass"}' $S/api/login)" 401 "login wrong password after setup 401"
ok "$(curl -s -c $JAR2 -o /dev/null -w %{http_code} -X POST $H -d '{"password":"setup-pass-123"}' $S/api/login)" 200 "login after setup 200"
contains "$(curl -s -b $JAR2 $S/api/proxies)" '🚀 节点选择' "proxies after setup login"
contains "$(curl -s -b $JAR2 $S/api/settings)" '"password_source": "file"' "settings password_source file"
# 修改密码：校验/成功/旧会话失效/当前会话保留/新旧密码登录
ok "$(curl -s -b $JAR2 -o /dev/null -w %{http_code} -X POST $H -d '{"current_password":"wrong-pass","new_password":"changed-pass-1","confirm_password":"changed-pass-1"}' $S/api/password)" 401 "change password wrong current 401"
ok "$(curl -s -b $JAR2 -o /dev/null -w %{http_code} -X POST $H -d '{"current_password":"setup-pass-123","new_password":"short","confirm_password":"short"}' $S/api/password)" 400 "change password too short 400"
ok "$(curl -s -b $JAR2 -o /dev/null -w %{http_code} -X POST $H -d '{"current_password":"setup-pass-123","new_password":"changed-pass-1","confirm_password":"changed-pass-2"}' $S/api/password)" 400 "change password mismatch 400"
ok "$(curl -s -b $JAR2 -o /dev/null -w %{http_code} -X POST $H -d '{"current_password":"setup-pass-123","new_password":"setup-pass-123","confirm_password":"setup-pass-123"}' $S/api/password)" 400 "change password same as current 400"
OLD_COOKIE=$(awk '$6=="sc_session"{print $7}' $JAR2)
ok "$(curl -s -b $JAR2 -c $JAR2 -o /dev/null -w %{http_code} -X POST $H -d '{"current_password":"setup-pass-123","new_password":"changed-pass-1","confirm_password":"changed-pass-1"}' $S/api/password)" 200 "change password ok"
ok "$(curl -s -o /dev/null -w %{http_code} -H "Cookie: sc_session=$OLD_COOKIE" $S/api/proxies)" 401 "old session invalid after change"
contains "$(curl -s -b $JAR2 $S/api/proxies)" '🚀 节点选择' "current session kept after change"
ok "$(stat -c %a $DATA2/password.hash)" 600 "password hash perms 600 after change"
contains "$(cat $DATA2/password.hash)" 'version=1' "password version bumped"
case "$(cat $DATA2/password.hash)" in *changed-pass-1*) FAIL=$((FAIL+1)); echo "FAIL plaintext new password in hash file";; *) PASS=$((PASS+1)); echo "PASS no plaintext new password in hash file";; esac
contains "$(cat $DATA2/audit.log)" '"action": "password-change"' "audit log password change"
case "$(cat $DATA2/audit.log)" in *changed-pass-1*|*setup-pass-123*) FAIL=$((FAIL+1)); echo "FAIL audit leaked password";; *) PASS=$((PASS+1)); echo "PASS audit no password";; esac
# 直接验哈希文件：新密码对、旧密码不对（真实登录在重启后一并验）
python3 - "$DATA2/password.hash" <<'PYEOF'
import hashlib, hmac, sys
line = open(sys.argv[1]).read().splitlines()[0]
algo, iters, salt_hex, digest_hex = line.split("$")
def check(pw):
    d = hashlib.pbkdf2_hmac("sha256", pw.encode(),
                            bytes.fromhex(salt_hex), int(iters))
    return hmac.compare_digest(d.hex(), digest_hex)
assert check("changed-pass-1") and not check("setup-pass-123")
print("hash check ok")
PYEOF
ok "$?" 0 "new password hash ok, old rejected"
# 重启后哈希仍生效
kill $SETUP_PID 2>/dev/null; sleep 0.5
env -u PANEL_PASSWORD MIHOMO_URL=http://127.0.0.1:$MOCK_PORT \
  MIHOMO_SECRET=test-secret PORT=$SETUP_PORT DATA_DIR=$DATA2 \
  python3 server.py & SETUP_PID=$!
sleep 1
write_jar $DATA2 $JAR2 1
contains "$(curl -s -b $JAR2 $S/api/proxies)" '🚀 节点选择' "session survives restart"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -d '{"password":"setup-pass-123"}' $S/api/login)" 401 "login old password rejected after change"
ok "$(curl -s -c $JAR2 -o /dev/null -w %{http_code} -X POST $H -d '{"password":"changed-pass-1"}' $S/api/login)" 200 "login new password ok after change"
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -b $JAR2 -X POST $H -d '{"current_password":"wrong-pass","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $S/api/password
done
ok "$(curl -s -b $JAR2 -o /dev/null -w %{http_code} -X POST $H -d '{"current_password":"wrong-pass","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $S/api/password)" 429 "change password wrong current rate limited"
kill $SETUP_PID 2>/dev/null; SETUP_PID=""
# TRUST_PROXY 开：限速按 X-Forwarded-For 首个 IP，HTTPS 时 cookie 带 Secure。
seed_password $DATA3 test-pass
env -u PANEL_PASSWORD TRUST_PROXY=1 MIHOMO_URL=http://127.0.0.1:$MOCK_PORT \
  MIHOMO_SECRET=test-secret PORT=$PROXY_PORT DATA_DIR=$DATA3 \
  python3 server.py & PROXY_PID=$!
sleep 1
P=http://127.0.0.1:$PROXY_PORT
HDRS=$(curl -s -D - -o /dev/null -X POST $H -H 'X-Forwarded-For: 203.0.113.10' -H 'X-Forwarded-Proto: https' -d '{"password":"test-pass"}' $P/api/login)
case "$HDRS" in *"sc_session="*"; Secure"*) PASS=$((PASS+1)); echo "PASS session cookie Secure behind https proxy";; *) FAIL=$((FAIL+1)); echo "FAIL session cookie Secure behind https proxy";; esac
HDRS=$(curl -s -D - -o /dev/null -X POST $H -H 'X-Forwarded-For: 203.0.113.10' -H 'X-Forwarded-Proto: http' -d '{"password":"test-pass"}' $P/api/login)
case "$HDRS" in *Secure*) FAIL=$((FAIL+1)); echo "FAIL cookie Secure on http proto";; *"sc_session="*) PASS=$((PASS+1)); echo "PASS cookie no Secure on http proto";; *) FAIL=$((FAIL+1)); echo "FAIL cookie missing on http proto";; esac
# 登录失败锁定按 XFF：同一 IP 错 5 次后对密码也 429，换 IP 不受影响
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -X POST $H -H 'X-Forwarded-For: 198.51.100.7' -d '{"password":"wrong"}' $P/api/login
done
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -H 'X-Forwarded-For: 198.51.100.7' -d '{"password":"test-pass"}' $P/api/login)" 429 "login locked after 5 fails"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -H 'X-Forwarded-For: 198.51.100.8' -d '{"password":"test-pass"}' $P/api/login)" 200 "login other IP not locked"
write_jar $DATA3 $JAR3
HDRS=$(curl -s -b $JAR3 -D - -o /dev/null -X POST $H -H 'X-Forwarded-Proto: https' -d '{}' $P/api/logout)
case "$HDRS" in *"Max-Age=0"*"; Secure"*) PASS=$((PASS+1)); echo "PASS logout cookie mirrors Secure";; *) FAIL=$((FAIL+1)); echo "FAIL logout cookie mirrors Secure";; esac
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -b $JAR3 -X POST $H -H 'X-Forwarded-For: 198.51.100.1' -d '{"current_password":"wrong","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $P/api/password
done
ok "$(curl -s -o /dev/null -w %{http_code} -b $JAR3 -X POST $H -H 'X-Forwarded-For: 198.51.100.1' -d '{"current_password":"wrong","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $P/api/password)" 429 "same XFF locked after 5 fails"
ok "$(curl -s -o /dev/null -w %{http_code} -b $JAR3 -X POST $H -H 'X-Forwarded-For: 198.51.100.2' -d '{"current_password":"wrong","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $P/api/password)" 401 "different XFF not locked"
contains "$(curl -s -b $JAR3 -H 'X-Forwarded-For: 198.51.100.2, 10.0.0.1' $P/api/proxies)" '🚀 节点选择' "different XFF can still use panel"
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -b $JAR3 -X POST $H -H 'X-Forwarded-For: not-an-ip' -d '{"current_password":"wrong","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $P/api/password
done
ok "$(curl -s -o /dev/null -w %{http_code} -b $JAR3 -X POST $H -H 'X-Forwarded-For: also-bad' -d '{"current_password":"wrong","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $P/api/password)" 429 "invalid XFF falls back to source IP"
kill $PROXY_PID 2>/dev/null; PROXY_PID=""
# TRUST_PROXY 开也不放行首次设置：带代理头一律 403
env -u PANEL_PASSWORD TRUST_PROXY=yes MIHOMO_URL=http://127.0.0.1:$MOCK_PORT \
  MIHOMO_SECRET=test-secret PORT=$PROXY_SETUP_PORT DATA_DIR=$DATA4 \
  python3 server.py & PROXY_PID=$!
sleep 1
PS=http://127.0.0.1:$PROXY_SETUP_PORT
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -H 'X-Forwarded-For: 192.168.1.5' -d '{"password":"setup-pass-123","confirm_password":"setup-pass-123"}' $PS/api/setup)" 403 "setup via proxy refused even with trust proxy"
ok "$(curl -s -o /dev/null -w %{http_code} -X POST $H -H 'X-Forwarded-Proto: https' -d '{"password":"setup-pass-123","confirm_password":"setup-pass-123"}' $PS/api/setup)" 403 "setup via forwarded proto refused"
kill $PROXY_PID 2>/dev/null; PROXY_PID=""
# TRUST_PROXY 关：X-Forwarded-For 被忽略，换 XFF 也绕不过限速（按 TCP 源聚合）
DATA5=$(mktemp -d); JAR5=$(mktemp)
seed_password $DATA5 test-pass
env -u PANEL_PASSWORD MIHOMO_URL=http://127.0.0.1:$MOCK_PORT \
  MIHOMO_SECRET=test-secret PORT=$PROXY_PORT DATA_DIR=$DATA5 \
  python3 server.py & PROXY_PID=$!
sleep 1
write_jar $DATA5 $JAR5
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -b $JAR5 -X POST $H -H "X-Forwarded-For: 198.51.100.$i" -d '{"current_password":"wrong","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $P/api/password
done
ok "$(curl -s -o /dev/null -w %{http_code} -b $JAR5 -X POST $H -H 'X-Forwarded-For: 198.51.100.99' -d '{"current_password":"wrong","new_password":"another-pass-1","confirm_password":"another-pass-1"}' $P/api/password)" 429 "XFF ignored for limiting without trust proxy"
kill $PROXY_PID 2>/dev/null; PROXY_PID=""
rm -rf $DATA5 $JAR5
# 模块级单元测试：日志截断 500 行、audit_recent 上限 50
UNITDATA=$(mktemp -d)
DATA_DIR=$UNITDATA PANEL_PASSWORD=unit-pass python3 - <<'PYEOF'
import os, sys, time
sys.path.insert(0, os.getcwd())
import server
for i in range(510):
    server.audit("switch", group="g", node=str(i))
lines = open(os.path.join(server.DATA_DIR, "audit.log")).readlines()
assert len(lines) == 500, len(lines)                 # 文件只保留最后 500 行
recent = server.audit_recent()
assert len(recent) == 50 and recent[0]["node"] == "509", recent[:1]
print("unit assertions ok")
PYEOF
ok "$?" 0 "audit truncation unit"
rm -rf $UNITDATA
# 控制器连不上时 overview 给明确错误而非空白
kill $MOCK_PID 2>/dev/null; sleep 0.5
contains "$(curl -s -b $JAR $B/api/overview)" '"controller_ok": false' "controller down state"

echo "---- $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
