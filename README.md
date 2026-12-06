# p2p-web

基于 WebRTC DataChannel 与通配符域名（`*.example.com`）实现的 P2P 网页访问系统。

* **Server（公网）**：持有通配符 TLS 证书，负责 `room_id ↔ host_id` 绑定管理、Host P-256 签名鉴权、按 SHA-256 去重的静态前端托管（支持 SPA 回退）以及 WebRTC 信令搭桥。
* **Host（内网 / NAT 后）**：持有本地 P-256 私钥，提供静态前端包并向 Server 注册，与浏览器建立纯 P2P 连接，承载所有业务 RPC、流式传输与终端用户鉴权。
* **Client（浏览器）**：直接访问 `https://{room_id}.example.com`，获得与普通网页一致的访问体验，通过前端基础库（`p2p-sdk.js`）经由 DataChannel 与 Host 交互。

## 文档索引

* [系统架构设计](docs/architecture.md)
* [前端 SDK 与传输协议规范](docs/sdk.md)
* [分阶段实现路线图](docs/roadmap.md)
* [生产部署与运维指引](docs/deployment.md)
* [Agent 与工程协作规范](AGENTS.md)

## 目录结构

```text
p2p-web/
├── cmd/
│   ├── server/          # 公网信令与静态托管服务端入口
│   └── host/            # 内网 Host 客户端入口（密钥生成、打包、注册、信令接入）
├── internal/
│   ├── auth/            # P-256 密钥生成、公钥编码、防重放签名与验签
│   ├── bundle/          # 静态前端 Zip 打包、SHA-256 校验、防路径穿越解压、CAS 缓存与 LRU GC
│   ├── filesvc/         # Host 侧沙盒化目录浏览、缩略图预览与流式下载 RPC 服务
│   ├── p2p/             # Host 侧纯 STUN WebRTC PeerConnection、流式通道与背压发送器
│   ├── protocol/        # Host/Client 与 Server 之间的信令及注册协议定义
│   ├── room/            # room_id <-> host_id 动态持久化绑定表与在线房间状态管理
│   ├── rpc/             # DataChannel rpc 控制信道 <=16KB 二进制分片重组器与鉴权中间件
│   ├── server/          # HTTP 静态托管、SPA 回退、管理员动态注册接口、IP 限流与信令路由
│   └── ws/              # 零外部依赖的 RFC 6455 WebSocket 实现（服务端 & 客户端）
├── sdk/                 # 浏览器端零依赖 ES Module 基础库 (p2p-sdk.js) 与自动化测试
├── examples/
│   ├── admin-portal/    # 纯静态管理员控制台（P-256 管理员签名绑房/解绑/列表、密钥生成、浏览器直传发布）
│   ├── hello-web/       # 基础 P2P Ping 演示页
│   ├── static-local/    # 纯本地静态 Room 示例（无 P2P，host publish 一次发布即离线）
│   └── file-browser/    # 完整示例：鉴权登录、目录浏览、缩略图预览与防 OOM 大文件流式下载
├── docs/                # 架构、SDK、部署与路线图文档
├── AGENTS.md
└── go.mod
```

## 快速开始

### 1. 运行测试

```bash
go test -race ./...
node --test sdk/p2p-sdk.test.mjs examples/admin-portal/portal.test.mjs
```

### 2. 生成管理员密钥与 Host P-256 密钥

```bash
go run ./cmd/host keygen -out ./admin.key
go run ./cmd/host keygen -out ./host.key
```

命令会在终端打印各自的 66 位压缩公钥编码（分别为 `-admin-pubkey` 与 `host_id`）。若需查看已有密钥文件的公钥，可执行：

```bash
go run ./cmd/host pubkey -key ./admin.key
```

### 3. 启动 `bifrost_server`（携带管理员公钥，无需 `rooms.json`）

```bash
go build -o ./bin/bifrost_server ./cmd/server
./bin/bifrost_server \
  -listen :8080 \
  -base-domain example.com \
  -admin-pubkey <管理员压缩公钥> \
  -cache-dir ./data/bundles
```

Server 不向未持有管理员私钥的请求暴露房间列表。Host 启动前，先由管理员通过 CLI（或 `examples/admin-portal` 管理员网页）携带 P-256 管理员签名动态绑定 `room_id ↔ host_id`：

```bash
go run ./cmd/host bind \
  -admin-key ./admin.key \
  -server http://127.0.0.1:8080 \
  -room demo \
  -host-id <上一步打印的 host_id>
```

管理员也可携带管理员私钥签名查询当前已绑定列表或解绑移除房间：

```bash
go run ./cmd/host list -admin-key ./admin.key -server http://127.0.0.1:8080
go run ./cmd/host unbind \
  -admin-key ./admin.key \
  -server http://127.0.0.1:8080 \
  -room demo
```

### 4. 启动 Host 注册房间并按需上传前端包

```bash
go run ./cmd/host run \
  -key ./host.key \
  -server http://127.0.0.1:8080 \
  -web-dir ./examples/file-browser \
  -share-dir ./shared \
  -password secret
```

Host 会自动将 `./examples/file-browser` 打包为 zip 并计算 SHA-256，携带防重放签名连接 Server；若 Server 缓存未命中，会自动上传并激活房间。也可先用 `-web-dir ./examples/hello-web` 测试基础信令与 P2P Ping。

### 5. 一次性发布纯本地静态 Room（无需后台保活）

若某个 Room 只需要纯静态前端（无需 P2P DataChannel），先由管理员将其绑定（可指定 `-mode static`），再使用 `publish` 子命令一次性上传发布即可退出（也可绑定 `admin` 房间后发布 `./examples/admin-portal` 作为纯静态管理员控制台入口）：

```bash
go run ./cmd/host publish \
  -key ./local.key \
  -server http://127.0.0.1:8080 \
  -web-dir ./examples/admin-portal
```

### 6. 访问静态页面

```bash
curl -H "Host: demo.example.com" http://127.0.0.1:8080/
```
