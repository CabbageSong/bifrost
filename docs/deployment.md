# 生产部署与运维指引

本文档介绍 `p2p-web` 在公网环境下的生产部署方案，涵盖通配符 TLS 证书配置、反向代理透传要求、缓存与限流调优以及 Prometheus 监控接入。

---

## 1. 域名与通配符 TLS 证书

系统依赖子域名 `{room_id}.{base_domain}` 为每个房间提供独立的浏览器 Origin 隔离（例如 `demo.example.com`）。

1. **DNS 配置**：
   * 添加泛解析记录：`*.example.com` → 公网 Server IP（`A` / `AAAA`）。
   * 若需要独立信令/管理入口（如 `signal.example.com`），均指向同一台公网 Server。
2. **通配符证书（DNS-01 签发）**：
   * 使用 `certbot` 或 `acme.sh` 通过 DNS API 申请 `*.example.com` 通配符证书。
   * 启动 Server 时可直接挂载证书（或前置 Nginx / Caddy 终结 TLS）：

```bash
./server \
  -listen :443 \
  -base-domain example.com \
  -rooms /etc/p2p-web/rooms.json \
  -cache-dir /var/lib/p2p-web/bundles \
  -cache-max-mb 2048 \
  -rate-limit 20 \
  -rate-burst 60 \
  -metrics-token "change-me-strong-token" \
  -tls-cert /etc/letsencrypt/live/example.com/fullchain.pem \
  -tls-key /etc/letsencrypt/live/example.com/privkey.pem
```

---

## 2. 反向代理配置（Nginx / Caddy）

若公网使用 Nginx / Caddy 终结 TLS 并反代至内网监听的 Server（如 `127.0.0.1:8080`），必须满足以下两点硬性要求：

1. **原样透传 `Host` 请求头**：Server 依赖 `Host` 头提取子域名 `room_id` 并校验 Client WebSocket 的 `Origin` 头。
2. **完整支持 WebSocket Upgrade 与上传包体**：`/_p2p/host/register` 与 `/_p2p/signal` 均为长连接 WebSocket；`/_p2p/host/bundle` 默认最大接收 `50 MiB` Zip。
3. **开启 `-trust-proxy`**：当 Server 位于反向代理后时可启用 `-trust-proxy`（默认仅信任 `-trusted-proxies` 指定的回环与内网网段，如 `127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`）；生产环境建议同时让 Server 仅监听回环端口（如 `-listen 127.0.0.1:8080`）并将 `-trusted-proxies` 收敛为反代主机 IP，且反向代理必须强制覆写 `X-Real-IP` 为 `$remote_addr`，防止客户端伪造请求头绕过限流。

### Nginx 示例

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl http2;
    server_name *.example.com;

    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    # 允许最大 50MB 的前端 Zip 上传（与 bundle.DefaultMaxCompressedBytes 对齐）
    client_max_body_size 52m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        # 关键：透传子域名 Host 头与真实客户端 IP
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;

        # 关键：WebSocket Upgrade 透传
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;

        # Host 信令为长连接，建议增大读写超时（Server 每 20s 会下发 WebSocket Ping）
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }
}
```

### Caddy 示例

Caddy 默认自动透传 `Host`、`Upgrade` 与 `X-Forwarded-For`，但**必须**显式添加 `header_up X-Real-IP {remote_host}` 以防客户端伪造 `X-Real-IP` 绕过限流：

```caddyfile
*.example.com {
    tls /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem
    request_body {
        max_size 52MB
    }
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Real-IP {remote_host}
    }
}
```

---

## 3. 内网 Host 与纯静态 Room 部署示例

### 3.1 P2P 动态房间（文件浏览器）

1. 在内网主机生成 P-256 密钥并获取 `host_id`：

```bash
./host keygen -out /etc/p2p-web/host.key
```

2. 将输出的 `host_id` 写入公网 Server 的 `rooms.json`：

```json
{
  "files": "<host_id>"
}
```

3. 启动 Host（挂载 `examples/file-browser` 前端并共享只读目录，启用口令鉴权）：

```bash
./host run \
  -key /etc/p2p-web/host.key \
  -server https://signal.example.com \
  -web-dir ./examples/file-browser \
  -share-dir /srv/shared \
  -user admin \
  -password "strong-password"
```

浏览器（Chromium 内核，如 Chrome / Edge）访问 `https://files.example.com` 即可登录、浏览目录、预览缩略图并通过 File System Access API 流式下载任意体积的大文件。

### 3.2 纯本地静态 Room（无 P2P、无需后台保活）

若某个应用仅需静态网页分发并在浏览器本地完成计算（不需要 WebRTC DataChannel 与后台常驻 Host），支持两种配置方式：

* **方式 A：远程一次性发布（推荐，复用 P-256 签名与 CAS 缓存）**
  在 `rooms.json` 中显式限定或允许 `static` 模式（省略 `"mode"` 时同时兼容 `p2p`/`static`）：

  ```json
  {
    "local": { "host_id": "<host_id>", "mode": "static" }
  }
  ```

  然后执行一次性发布命令，校验上传并激活后即退出 `0`，Server 会将状态持久化到 `{cache_dir}/static_rooms.json` 并保护对应包不被 LRU GC 淘汰：

  ```bash
  ./host publish \
    -key /etc/p2p-web/local.key \
    -server https://signal.example.com \
    -web-dir ./examples/static-local
  ```

* **方式 B：Server 本机目录直挂（`static_dir`）**
  若静态目录位于 Server 本机，可直接在 `rooms.json` 指向目录（无需 `host_id` 与信令连接）：

  ```json
  {
    "docs": { "static_dir": "/var/www/docs" }
  }
  ```

> **提示**：
> - Server 对两种纯静态房间均会自动拒绝 `WSS /_p2p/signal` 握手（返回错误码 `P2P_DISABLED`），并保持正常的 SPA 路由回退与 Origin 隔离。
> - 可直接发布 `./examples/admin-portal` 作为纯静态项目管理入口（支持同域 `/_p2p/health` 与 `/_p2p/metrics` 监控、`rooms.json` 校验生成、P-256 密钥生成及浏览器端签名直传发布）。

---

## 4. 监控指标（Prometheus）与运维调优

Server 在 `GET /_p2p/metrics` 暴露标准 Prometheus Text 格式指标；生产环境建议配置 `-metrics-token` 并在采集任务中携带 `Authorization: Bearer <token>`：

| 指标名 | 类型 | 含义 |
| :--- | :--- | :--- |
| `p2pweb_bound_rooms` | gauge | `rooms.json` 配置的绑定房间总数 |
| `p2pweb_online_rooms` | gauge | 当前在线的 P2P 房间数 |
| `p2pweb_static_rooms` | gauge | 已持久化的静态模式房间及本地目录房间总数 |
| `p2pweb_signaling_clients` | gauge | 当前正在进行 WebRTC 握手的信令客户端数 |
| `p2pweb_http_static_requests_total` | counter | 静态资源与 SPA 请求总数 |
| `p2pweb_host_registrations_total` | counter | 鉴权通过的 Host 注册次数 |
| `p2pweb_bundle_uploads_total` | counter | 完成校验的静态前端包上传次数 |
| `p2pweb_client_signals_total` | counter | 接入的客户端信令会话总数 |
| `p2pweb_rate_limited_total` | counter | 被 IP 限流器拒绝的信令/上传请求数 |

* **LRU 缓存 GC**：每次成功上传新包后，若缓存目录占用超过 `-cache-max-mb`（默认 `2048 MiB`），Server 会自动按最近访问时间淘汰最旧的非活跃包；当前在线房间及待上传房间引用的 SHA-256 会被严格保留。
* **纯 P2P 连通性提示**：系统不部署任何 TURN 中继。若客户端位于对称型 NAT 或封禁 UDP 出站的企业内网下，`p2p-sdk.js` 会进入 `'failed'` 状态并向用户展示网络受限提示。
