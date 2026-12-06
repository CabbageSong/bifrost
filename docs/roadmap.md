# 分阶段实现路线图

项目分为四个阶段渐进落地，每个阶段均具备独立可验证的交付物与自动化测试。

## 阶段一：信令与静态托管骨架（已完成）

**目标**：打通 Server 与 Host 的完整注册、鉴权、静态包按需上传缓存、子域名静态托管（含 SPA 回退）以及 Client ↔ Server ↔ Host 的 WebSocket 信令透明转发。

* **核心交付**：
  * `internal/auth`：P-256 密钥对生成、PEM 持久化、压缩公钥编码（`host_id`）、带时间戳防重放的 ECDSA 签名与验签。
  * `internal/bundle`：前端目录确定性 Zip 打包、SHA-256 计算、解压防路径穿越（Zip Slip）与体积限制（防 Zip 炸弹）、基于 SHA-256 的内容寻址缓存（CAS）。
  * `internal/room`：`room_id ↔ host_id` 动态持久化绑定管理、在线房间状态管理、一次性上传令牌管理。
  * `internal/ws`：零外部依赖的 RFC 6455 WebSocket 服务端与客户端实现。
  * `internal/server`：子域名解析、原样静态文件托管、SPA 回退 `index.html`、Host 注册/上传接口、Client 信令透明转发。
  * `cmd/server` 与 `cmd/host`：可执行 CLI（支持 `host keygen`、`host run`、`server`）。
  * 完整单元测试与端到端集成测试。
* **验收标准**：
  * 伪造签名或过期时间戳注册被 Server 拒绝。
  * 首次注册触发 `UPLOAD_REQUIRED` 并完成上传；重复注册同一 `sha256` 直接命中缓存跳过上传。
  * 访问 `room_id.example.com/` 返回 `index.html`，访问 `/settings/user` 自动回退 `index.html`，访问 `/missing.js` 返回 `404`。
  * Client 连接 `/_p2p/signal` 后可与在线 Host 完成 `offer` / `answer` / `ice_candidate` 双向转发。

## 阶段二：WebRTC P2P 建联与控制流 RPC（已完成）

**目标**：接入 Host 端 WebRTC 引擎（如 `pion/webrtc`）与浏览器端 `p2p-sdk.js`，跑通纯 P2P 建联与 `rpc` 控制信道。

* **核心交付**：
  * Host 端 `PeerConnection` 管理（仅配置 STUN，无 TURN）与 `rpc` DataChannel 监听。
  * Go 端与 JS 端统一的 16KB 分片重组编码器与请求-响应多路复用。
  * Host 侧中间件机制（支持在 `auth.login` 前拦截未鉴权 RPC）。
  * 浏览器端 `p2p-sdk.js` 基础版（`connect`、`rpc`、`onPush`、连接状态事件）。

## 阶段三：独立流式通道与防 OOM 大文件下载（已完成）

**目标**：实现业务数据面与控制面彻底分离，支持大文件高吞吐流式传输与 Chromium 流式落盘下载。

* **核心交付**：
  * 基于 `rpc` 协商的动态 `stream:<stream_id>` DataChannel 生命周期管理。
  * Host 端与浏览器端双向 `bufferedAmount` 水位线背压控制。
  * `p2p-sdk.js` 集成 `downloadStream`（强依赖 Chromium `window.showSaveFilePicker`，不支持直接抛出 `ERR_UNSUPPORTED_BROWSER`）与 `openReadStream`。
  * 大文件（GB 级）传输吞吐与内存稳定性验证。

## 阶段四：参考示例与工程加固（已完成）

**目标**：提供开箱即用的原生 HTML/JS 示例前端模板，并完善生产级运维与稳定性能力。

* **核心交付**：
  * `examples/file-browser`：原生 HTML/JS 实现的“登录鉴权 + 目录浏览 + 缩略图预览 + 大文件流式下载”完整示例。
  * Server 侧可选增强：基于 IP 的信令限流、缓存 LRU 垃圾回收、管理员动态签名注册与鉴权查询。
  * 生产部署指引（通配符证书配置、反向代理透传 `Host` 头与 WebSocket Upgrade）。
