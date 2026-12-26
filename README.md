# Speedo Clash

OpenClash / Mihomo 节点管理面板。在外面用手机打开网页，就能切换节点、测延迟、切模式、看连接并断开，不用进 OpenWrt 后台。

一个 Docker 容器，部署在任意一台能访问到 OpenClash 控制器（external-controller，默认 9090 端口）的机器上即可：家里的 NAS、软路由旁边的服务器、树莓派都可以。

作者：Speedo

## 界面预览

![概览](docs/screenshots/overview.png)

![节点](docs/screenshots/nodes.png)

<p align="center"><img src="docs/screenshots/mobile.png" width="360" alt="手机端概览"> <img src="docs/screenshots/login.png" width="360" alt="登录页"></p>

## 功能

- **节点**：策略组卡片，展开看全部节点，当前节点高亮，点一下切换；整组测延迟，延迟红黄绿标注，可按延迟排序。成员本身是策略组时会标「策略组」并显示它当前选的节点，点「查看」直接跳到那个组展开；组头和概览会显示最终落到的节点（如「手动选择 → 香港 01」）
- **概览**：连接数（点开进连接页）、实时上下行速率与累计流量、规则/全局/直连模式切换、控制器状态
- **连接**：当前连接列表（域名/IP、来源设备、走的策略组与最终节点、命中规则、上下行流量、已连接时长），可搜索、按流量或最近排序，每 3 秒自动刷新；可断开单条或全部连接（切节点后旧连接还挂着时用）
- **设置**：控制器地址、secret 是否已设置、修改面板密码、关于（版本/作者）、最近操作记录（默认显示最近 5 条，点「展开全部」最多看 50 条，日志文件只保留最后 500 条）。配置里有 provider 类型的订阅时，这里还会出现「订阅 (provider)」区：provider 列表、上次更新时间、一键更新订阅；整份订阅文件类配置没有 provider，该区不显示
- 手机底栏 + PC 侧边栏双界面，深色/浅色/跟随系统；登录页四场景渐变背景轮换（可点圆点切换）；登录只验密码（无验证码）+ 失败锁定（5 次锁 5 分钟）；secret 只存在服务端，不下发浏览器

## 前提：开启 OpenClash 控制器

面板通过 Mihomo 的 external-controller 接口工作。OpenClash 默认已开启，确认两件事：

1. OpenClash → 插件设置里记下 **secret（管理密钥）**，没有就自己设一个；
2. 控制器端口默认 `9090`。面板要能访问到 `http://路由器IP:9090`。

## 部署

### Docker Compose（推荐）

```yaml
services:
  speedo-clash:
    image: speedoa/speedo-clash:latest
    container_name: speedo-clash
    restart: unless-stopped
    ports:
      - "18090:18090"
    environment:
      MIHOMO_URL: "http://192.168.1.1:9090"   # 改成你的路由器 IP
      MIHOMO_SECRET: ""                        # OpenClash 的 secret，没有留空
      # PANEL_PASSWORD 不用填：首次打开面板时在页面上设置（见下）
    volumes:
      - ./data:/data
```

```bash
docker compose up -d
```

浏览器打开 `http://部署机器IP:18090`。**首次打开会进入设置页**，自己定一个面板密码（至少 8 位，输入两次），设置好后用它登录。密码只以加盐哈希存在数据目录里，不进 compose 文件。

> 首次设置请在**局域网内直连**完成（家里 Wi-Fi 下打开上面的内网地址）。为安全起见，设置接口只接受局域网/回环直连请求，通过公网或反向代理访问会被拒绝。**先在内网把密码设好，再**按下面「在外面访问」暴露到外面。

### Docker Run

```bash
docker run -d --name speedo-clash --restart unless-stopped \
  -p 18090:18090 \
  -e MIHOMO_URL="http://192.168.1.1:9090" \
  -e MIHOMO_SECRET="" \
  -v ./data:/data \
  speedoa/speedo-clash:latest
```

同样，首次在局域网打开 `http://部署机器IP:18090` 设置面板密码。

## 配置

| 环境变量 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `PANEL_PASSWORD` | 否 | 无 | 面板登录密码（备选方式，见下）。设置后优先于首次设置页的密码 |
| `MIHOMO_URL` | 否 | `http://127.0.0.1:9090` | OpenClash/Mihomo 控制器地址，如 `http://192.168.1.1:9090` |
| `MIHOMO_SECRET` | 否 | 空 | 控制器的 secret，OpenClash 里设了就填 |
| `PORT` | 否 | `18090` | 面板监听端口 |
| `PANEL_PORT` | 否 | `18090` | Compose 宿主机端口（在 `.env` 里写），18090 被占时改这个 |
| `DATA_DIR` | 否 | `/data` | 数据目录（密码哈希 `password.hash`、登录会话密钥、操作记录） |
| `DELAY_TEST_URL` | 否 | `http://www.gstatic.com/generate_204` | 测延迟用的地址。默认用 http 是 Clash 系的标准做法；换 https 会多一轮 TLS 握手，数字明显变大，不代表节点变慢 |
| `TRUST_PROXY` | 否 | 关 | 设为 `1`/`true`/`yes` 时信任反向代理的 `X-Forwarded-For` / `X-Forwarded-Proto`（见下「HTTPS 反向代理」）。只在面板只经你自己的反代访问时开 |

## 面板密码

两种设置方式，选一种即可：

1. **首次打开页面设置（推荐）**：不填 `PANEL_PASSWORD`，容器启动后在局域网打开面板，按页面提示设置。密码只存加盐哈希（数据目录的 `password.hash`，权限 600），明文不落盘、不进 compose。设置完成后设置页永久关闭。
2. **环境变量**：在 compose / Docker Run 里填 `PANEL_PASSWORD`。适合习惯用配置文件管理的人；填了之后首次设置页不再出现，且该密码优先于页面设置的密码。

没有默认密码。两种都没设时面板处于首次设置模式，除设置页和健康检查外所有接口都不可用。

登录只验密码，没有验证码：靠强密码 + 失败锁定（同一 IP 失败 5 次锁定 5 分钟）。所以密码务必设强一点、别和别的服务共用；首次设置密码页只允许局域网直连。

### 修改密码

页面设置的密码可以在面板「设置 → 修改密码」里改：输入当前密码和新密码（至少 8 位）即可。修改后其他已登录的设备会被退出、需要用新密码重新登录，当前设备不受影响。当前密码输错会计入登录失败锁定。

用环境变量 `PANEL_PASSWORD` 设的密码不能在面板里改（设置页会说明），请改环境变量后重建容器。

### 忘记密码 / 重置

页面设置的密码忘了：停掉容器，删掉数据目录里的 `password.hash`（compose 示例里是 `./data/password.hash`），再启动容器，然后在局域网重新打开面板设置新密码。

```bash
docker compose down
rm ./data/password.hash
docker compose up -d
```

如果怀疑密码泄露，建议同时删掉 `./data/session.key`，这样之前已登录的会话会全部失效，需要重新登录。用环境变量设密码的则改 `PANEL_PASSWORD` 后重建容器，删 `password.hash` 不起作用。

## 在外面访问

面板本身是 HTTP，也不自带域名和证书。想在外面用，两种方式：

1. **HTTPS 反向代理**（推荐）：域名解析、证书、反代都用你自己的，面板只负责被反代。步骤：
   - 准备一个你自己的域名（或子域名，如 `clash.example.com`），在 DNS 服务商处加 A 记录指向家里公网 IP；家里是动态 IP 的，用路由器/NAS 的 DDNS 功能让它自动跟随（没有公网 IP 的宽带走不通这条，改用下面的组网方式）；
   - 路由器把 443 端口映射到跑反代的机器（已有反代在用的不用重复映射）；
   - 用你现有的反代（Nginx / Caddy / 1Panel 等）建一个站点：域名填上面的，证书用 Let's Encrypt 等自动签发，反代目标填面板地址 `http://部署机器IP:18090`（反代和面板在同一台机器就是 `http://127.0.0.1:18090`）；
   - 在外面打开 `https://你的域名` 登录。务必用强密码，并按下面「HTTPS 反向代理」开 `TRUST_PROXY`。
2. **组网工具**：Tailscale 等组网后直接访问内网地址，不暴露公网，不用域名和证书。

### HTTPS 反向代理

面板在反代后面时，所有访客的源 IP 看起来都是反代自己的：不开 `TRUST_PROXY` 的话，登录失败锁定会把所有人算在一起，攻击者失败 5 次就能把你也锁在门外，会话 cookie 也不会带 `Secure`。所以经反代访问时：

1. compose 里加环境变量 `TRUST_PROXY: "1"`；
2. 反代把真实客户端 IP 和协议传给面板。Nginx / OpenResty 示例：

```nginx
server {
    listen 443 ssl;
    server_name clash.example.com;   # 改成你的域名，证书配置略

    location / {
        proxy_pass http://127.0.0.1:18090;   # 面板地址
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

开了之后：登录限速和操作记录按 `X-Forwarded-For` 的第一个 IP（真实客户端）算，HTTPS 访问时会话 cookie 自动带 `Secure`；局域网直连 HTTP 访问照常可用。

**警告：`TRUST_PROXY` 只能在面板只经你自己的可信反代访问时开。** 如果面板端口能被直接访问（裸 HTTP 公网直连、端口映射等），任何人都能伪造 `X-Forwarded-For` 换 IP 绕过登录锁定，这时千万别开。另外首次设置密码不受 `TRUST_PROXY` 影响：带代理头的请求一律拒绝，仍然必须先在局域网直连把密码设好，再走反代。

## 安全警告

- **绝对不要把 Mihomo 的 9090 控制器端口映射到公网。** 谁拿到它谁就能完全控制你的代理。只暴露面板，面板只放行切换节点、测延迟等白名单操作，secret 不出服务端。
- 面板暴露公网时**必须**走 HTTPS 反代 + 强密码，不要裸 HTTP 公网直连。
- **先在局域网把首次密码设好，再暴露到公网/反代。** 设置接口只接受局域网直连、拒绝公网和反代转发请求，但顺序别反过来。
- 登录没有验证码，安全靠强密码 + 失败锁定（同一 IP 失败 5 次锁定 5 分钟）。公网暴露时务必用强密码、走 HTTPS 反代，建议在反代层再加一层认证（如 Basic Auth / 访问控制），或者干脆用 Tailscale 等组网工具访问，不要裸 HTTP 公网直连。

## 说明

- 延迟数字是 Mihomo 经代理发一个完整 HTTP 请求的耗时，不是 ping，几百毫秒属正常。徽章颜色：≤600ms 绿、601–1000ms 黄、>1000ms 红；测不通显示「超时」，没测过显示「—」。
- 自动选择类策略组（URLTest/Fallback 等）只能看不能手动切换，这是 Mihomo 本身的限制。
- 底栏是概览 / 节点 / 连接 / 设置。订阅更新只针对 provider 类型的订阅，有 provider 时才在设置页出现；如果你的配置是整份订阅文件，设置页不会有订阅区，更新订阅仍在 OpenClash 里做。
- 断开连接后，App 一般会自动重连并按当前规则/节点重新分流；断开全部时正在用的连接会短暂中断。
- 改订阅链接、增删节点、改规则这类配置层操作不在面板范围内，仍去 OpenClash 里改。

## 常见问题

**拉镜像失败 / connection reset**：国内直连 Docker Hub 常被重置，需要给 Docker 配镜像加速源，或让拉镜像流量走代理（OpenClash 规则里把 `registry-1.docker.io`、`auth.docker.io`、`production.cloudflare.docker.com` 走代理）。注意个别加速源会按镜像名拦截带 clash 字样的镜像（提示「可能违反相关地区法律」），换一个加速源即可，例如：

```bash
docker pull dockerproxy.net/speedoa/speedo-clash:latest
docker tag dockerproxy.net/speedoa/speedo-clash:latest speedoa/speedo-clash:latest
docker compose up -d
```

**面板显示「控制器返回 HTTP 401」**：OpenClash 那边有 secret，但 `MIHOMO_SECRET` 没填或填错。OpenClash 安装时会自动生成面板密码，很多人没改过、以为没密码。在路由器上查：

```bash
uci get openclash.config.dashboard_password
```

把查到的值填进 compose 的 `MIHOMO_SECRET: "查到的值"`，然后 `docker compose up -d` 重建容器（改环境变量必须重建，光 restart 不生效）。

## 开发

纯 Python 标准库，单文件 `server.py`，无第三方依赖。

```bash
# 本地测试（mock Mihomo + curl 断言）
bash tests/run_tests.sh
```
