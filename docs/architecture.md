# 系统架构设计文档

## 1. 系统总体架构

系统由 **Server**、**Host**、**Client** 三方组成。Server 仅承担公网入口、静态前端分发与 WebRTC 信令搭桥，不承载业务数据流量，也不提供 TURN 中继；所有业务交互与用户鉴权均在 Client 与 Host 建立 P2P DataChannel 后点对点完成。

```mermaid
flowchart LR
    subgraph ClientSide["Client (浏览器)"]
        UI["静态前端页面 + P2P SDK"]
    end

    subgraph ServerSide["Server (公网 + 通配符证书 *.example.com)"]
        HTTP["HTTPS 静态分发 / SPA 回退"]
        SIG["WSS 信令搭桥 & Host 注册校验"]
        CAS["静态包缓存 (按 SHA-256 去重)"]
    end

    subgraph HostSide["Host (NAT 后 / 内网)"]
        AGENT["P2P Host Agent (P-256 私钥)"]
        AUTH["业务服务 & 用户鉴权"]
    end

    UI -- "1. HTTPS 获取静态前端" --> HTTP
    HTTP --> CAS
    AGENT -- "2. WSS 注册(带签名) / 按需上传前端包" --> SIG
    SIG --> CAS
    UI -- "3. WSS 交换 SDP / ICE" --> SIG
    SIG -- "转发信令" --> AGENT
    UI <-- "4. WebRTC P2P DataChannel (RPC / Stream)" --> AGENT
    AGENT --> AUTH
```

### 1.1 角色与职责边界

| 角色 | 核心职责 | 明确不做的事 |
| :--- | :--- | :--- |
| **Server** | 持有 `*.example.com` 通配符证书；维护 `room_id ↔ host_id` 绑定；校验 Host 注册签名；按 SHA-256 缓存并分发静态前端；转发 WebRTC 信令（SDP/ICE）。 | 不做 TURN 流量中继；不解析业务数据；不管理终端用户账号；不篡改/注入静态 HTML 内容。 |
| **Host** | 持有本地 P-256 密钥对；打包并上报本地静态前端 SHA-256；维持与 Server 的信令长连接；与 Client 建立 WebRTC 连接；处理业务 RPC、流式传输与用户鉴权。 | 不需要公网 IP 或独立域名证书。 |
| **Client** | 直接访问 `https://{room_id}.example.com`；加载静态页面与 P2P SDK；通过同域信令完成打洞建联；通过 DataChannel 交互。 | 无需安装客户端插件；不同 `room_id` 天然享有浏览器 Origin 隔离。 |

### 1.2 网络连通性前提

系统采用 **纯 P2P（ICE + STUN）** 模式，Server 下发或前端内置 STUN 列表协助 NAT 打洞，不配置 TURN 中继。在对称型 NAT 或完全封禁 UDP 的网络环境下，建联可能失败；SDK 捕获 `iceConnectionState === "failed"` 后向用户展示明确的网络受限提示。

## 2. 核心工作流

### 2.1 管理员动态 Room 注册与 Host 静态包同步

1. 管理员预先生成 P-256 管理员密钥对，将压缩公钥（`-admin-pubkey`）配置给 `bifrost_server` 启动。服务端启动时**不需要**静态 `rooms.json`，仅从 `-cache-dir` 恢复已持久化的动态绑定（`rooms_bindings.json`）与静态房间状态（`static_rooms.json`）。
2. 部署者在 Host 端生成 P-256 密钥对（`host keygen`），获取压缩公钥编码 `host_id` 并提交给管理员。
3. 管理员使用管理员私钥在本地或浏览器管理台（`examples/admin-portal` / `host bind`）对 `admin-bind|<room_id>|<host_id>|<mode>|<timestamp>` 签名，通过 `POST /_p2p/admin/rooms` 动态注册或更新绑定关系（可通过 `POST /_p2p/admin/rooms/unbind` 解绑，或携带管理员签名调用 `POST /_p2p/admin/rooms/list` 查看已绑定列表）。Server 校验时间窗（`±60s`）、防重放签名及 `host_id` 唯一性后，持久化到 `{cache_dir}/rooms_bindings.json`。
   * **隐私与最小暴露原则**：Server 不提供任何未鉴权的房间枚举或公开统计接口；未持有管理员私钥的请求无法查看或列举任意 Room 名称。
4. 绑定完成后，Host 启动注册流程（支持常驻 P2P 模式 `p2p` 与一次性静态发布模式 `static`）：
   * Host 将本地静态前端目录打包为 Zip，计算其 `bundle_sha256`（十六进制小写）。
   * Host 使用 P-256 私钥对 `bundle_sha256 + "|" + unix_timestamp` 进行 ECDSA 签名。
   * Host 通过 WebSocket 连接 Server（`/_p2p/host/register`），发送 `host_id`、`bundle_sha256`、`mode`（省略默认 `p2p`）、`timestamp` 与 `signature`。
5. Server 校验流程：
   * 校验 `timestamp` 与当前服务器时间差在允许窗口内（默认 `±60s`），并通过窗口内签名去重缓存拦截重复重放的注册报文。
   * 根据 `host_id` 查询动态绑定表获取对应的 `room_id`，验证 `mode` 是否符合该房间的绑定策略（不符返回 `MODE_NOT_ALLOWED`），并使用 `host_id` 公钥验签。
   * 查询本地按 `sha256` 索引的静态包缓存（CAS）：
     * **命中**：若为 `p2p` 模式则将房间置为 `ONLINE`（Host 断开即下线）；若为 `static` 模式则持久化至 `{cache_dir}/static_rooms.json` 并回复 `registered`（Host 即可退出，无需后台保活，且该 SHA-256 受缓存 GC 保护）。
     * **未命中**：生成一次性 `upload_token`，回复 `upload_required`。
6. 按需上传与安全校验：
   * Host 收到 `upload_required` 后，通过 `POST /_p2p/host/bundle` 携带 `upload_token` 上传 Zip 压缩包。
   * Server 校验上传流的实际 `sha256` 与声明一致，限制压缩体积（默认 ≤ 50MB）与解压后总体积（默认 ≤ 200MB），拦截包含 `..`、绝对路径或 `_p2p` 目录的 Zip 条目（防 Zip Slip），验证通过后原子落盘至缓存目录（`-cache-dir`，默认 `./data/bundles/{sha256}/`）。
   * Server 激活房间（P2P 在线或持久化静态房间）并通知 Host `registered`。

### 2.2 Client 访问与 WebRTC 建联

1. Client 访问 `https://{room_id}.example.com/`，Server 原样返回对应缓存目录中的 `index.html` 及其引用的静态资源。
2. 对纯前端静态应用（`mode: "static"`），页面直接在浏览器本地运行即可，无需连接信令或任何后台保活进程；若客户端尝试连接 `wss://{room_id}.example.com/_p2p/signal`，Server 会明确返回 `P2P_DISABLED`。
3. 对 P2P 房间，页面中的 `p2p-sdk.js` 连接同域信令接口 `wss://{room_id}.example.com/_p2p/signal`，Server 确认 `room_id` 有在线 P2P Host 后分配临时 `client_id`，返回 `ready`（含 `client_id` 与 STUN `ice_servers`）。
4. Client 创建 `RTCPeerConnection` 与默认控制信道 `DataChannel("rpc")`，发送 `OFFER`；Server 透明转发给对应 Host。
5. Host 创建 `RTCPeerConnection` 回复 `ANSWER`，双方通过 Server 完成 Trickle ICE 候选交换。
6. P2P 建联成功且 `rpc` 通道打开后，Client 与 Server 的信令 WebSocket 即可断开；后续所有业务交互与用户登录鉴权完全在 DataChannel 内点对点完成。

## 3. Server 侧路由与静态托管规范

Server 从 HTTP 请求的 `Host` 头解析子域名 `room_id`（基于配置的 `base_domain`，如 `example.com`）：

* **系统保留路径（`/_p2p/*`）**：
  * `POST /_p2p/admin/rooms`：管理员 P-256 签名动态绑定/更新 `room_id ↔ host_id`。
  * `POST /_p2p/admin/rooms/unbind`：管理员 P-256 签名解绑指定 `room_id`。
  * `POST /_p2p/admin/rooms/list`：管理员 P-256 签名查询当前已绑定 Room 列表及状态（未鉴权拒绝）。
  * `WSS /_p2p/signal`：Client 信令通道（仅在房间子域名下提供）。
  * `WSS /_p2p/host/register`：Host 注册与信令长连接通道。
  * `POST /_p2p/host/bundle`：Host 上传静态前端压缩包通道。
  * `GET /_p2p/health`：服务端最小存活检查接口（仅返回 `{"status":"ok"}`，不暴露任何房间或统计信息）。
* **静态托管与 SPA 回退**：
  * 除 `/_p2p/*` 外，所有 GET/HEAD 请求均直接映射到 `{cache_dir}/{active_sha256}/`，绝不修改 HTML 内容。
  * 当请求路径未命中静态文件时：若路径末尾带有静态资源后缀（如 `.js`, `.css`, `.png`, `.jpg`, `.svg`, `.ico`, `.wasm`, `.json`, `.map`, `.woff2` 等），返回 `404 Not Found`；否则回退返回 `index.html`（HTTP `200`）。
  * 房间未绑定返回 `404`；P2P 房间已绑定但 Host 离线返回 `503 Service Unavailable`；已发布的 `static` 房间无需 Host 在线，持续返回静态资源（`200`）。

## 4. DataChannel 传输层架构

详细帧结构与 API 定义见 [docs/sdk.md](sdk.md)，核心架构原则如下：

1. **控制面与数据面分离**：
   * `rpc`（单条常驻、可靠有序）：承载鉴权、心跳、业务 RPC、服务端 Push 与流元数据协商。
   * `stream:<stream_id>`（按需创建、用完即关）：承载文件传输、日志流等大数据，避免阻塞控制信令。
2. **分片与背压**：
   * 单条 DataChannel 消息严格 ≤ 16KB，SDK 层自动分片与重组。
   * 发送端监控 `dc.bufferedAmount`（高水位 256KB、低水位 64KB），超水位暂停读取数据源，等待 `bufferedamountlow` 恢复。
3. **大文件下载防 OOM（仅支持 Chromium）**：
   * 浏览器端大文件下载直接采用 **File System Access API**（`window.showSaveFilePicker` + `FileSystemWritableFileStream`），收到每个 16KB 分片立即异步落盘并释放内存引用，彻底杜绝浏览器 OOM。
   * **不提供降级方案**：若当前浏览器不支持 `window.showSaveFilePicker`，SDK 直接抛出 `ERR_UNSUPPORTED_BROWSER` 错误，提示用户使用 Chromium 内核浏览器（如 Chrome / Edge）。

## 5. 安全边界与运维加固

* **核心安全设计**：管理员 P-256 签名动态绑房与鉴权列表查询、Host P-256 非对称身份验证、时间戳与窗口内签名去重防重放、禁止未鉴权房间名枚举、SHA-256 内容完整性校验、Zip Slip / Zip 炸弹防护、通配符子域名 Origin 隔离。
* **阶段四运维加固**：
  * Server 侧基于 IP 的令牌桶信令、管理与上传限流（`429 Too Many Requests`）。
  * 基于 SHA-256 内容寻址缓存的 LRU 自动淘汰（保护在线与待激活房间包）。
  * [生产部署指引](deployment.md)。
