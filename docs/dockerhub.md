# Speedo Clash

OpenClash / Mihomo 节点管理面板。在外面用手机打开网页，就能切换节点、测延迟、切模式、看连接并断开，不用进 OpenWrt 后台。

一个 Docker 容器，部署在任意一台能访问到 OpenClash 控制器（external-controller，默认 9090 端口）的机器上即可：家里的 NAS、软路由旁边的服务器、树莓派都可以。支持 amd64 / arm64。

## 界面预览

![概览](https://raw.githubusercontent.com/speedoa/speedo-clash/main/docs/screenshots/overview.png)

![节点](https://raw.githubusercontent.com/speedoa/speedo-clash/main/docs/screenshots/nodes.png)

<p align="center"><img src="https://raw.githubusercontent.com/speedoa/speedo-clash/main/docs/screenshots/mobile.png" width="360" alt="手机端概览"> <img src="https://raw.githubusercontent.com/speedoa/speedo-clash/main/docs/screenshots/login.png" width="360" alt="登录页"></p>

## 功能

- **节点**：策略组卡片展开看全部节点，当前节点高亮，点一下切换；整组测延迟，延迟红黄绿标注，可按延迟排序；嵌套策略组显示最终落到的节点
- **概览**：连接数、实时上下行速率与累计流量、规则/全局/直连模式切换、控制器状态
- **连接**：当前连接列表（域名/IP、来源设备、走的策略组与最终节点、命中规则、流量、时长），可搜索排序、自动刷新，可断开单条或全部
- **设置**：修改面板密码、最近操作记录；配置里有 provider 类型的订阅时可一键更新订阅
- 手机底栏 + PC 侧边栏双界面，深色/浅色/跟随系统；登录只验密码（无验证码）+ 失败锁定（5 次锁 5 分钟）；OpenClash 的 secret 只存在服务端，不下发浏览器

## 部署

前提：OpenClash 已开启 external-controller（默认 9090 端口），记下它的 secret（管理密钥），面板要能访问到 `http://路由器IP:9090`。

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
    volumes:
      - ./data:/data
```

```bash
docker compose up -d
```

浏览器打开 `http://部署机器IP:18090`，**首次在局域网内打开**时在页面上设置面板密码（至少 8 位），设置好后用它登录。

想在外面访问：用你自己的域名 + HTTPS 反向代理（Nginx / Caddy / 1Panel 等）指到面板端口，并给面板加环境变量 `TRUST_PROXY: "1"`；或者用 Tailscale 等组网工具直接访问内网地址。详细配置、安全说明见 GitHub 仓库 README。

## 安全警告

- **绝对不要把 Mihomo 的 9090 控制器端口映射到公网。** 只暴露面板，面板只放行切换节点、测延迟等白名单操作，secret 不出服务端。
- 面板暴露公网时**必须**走 HTTPS 反向代理 + 强密码，不要裸 HTTP 公网直连。登录没有验证码，靠强密码 + 失败锁定（5 次锁 5 分钟），建议反代层再加一层认证，或用组网工具访问。
- **先在局域网把首次密码设好，再暴露到公网/反代。** 设置接口只接受局域网直连、拒绝公网和反代转发请求。

作者：Speedo · MIT License
