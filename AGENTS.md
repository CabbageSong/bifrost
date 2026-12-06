# AGENTS.md

本文件定义 `p2p-web` 项目的架构边界、开发约定与工程红线，供人类开发者与 AI 编程助手共同遵循。

## 1. 核心架构红线（不可违背）

1. **纯 P2P，不做 TURN**：Server 只负责静态前端分发与信令搭桥，绝不转发业务流量，不集成 TURN 中继。
2. **绝不劫持或篡改静态 HTML**：Server 托管的前端文件必须原样下发，禁止向 `index.html` 注入 `<script>`、修改 DOM 或强行挂载 Service Worker。
3. **Host 侧全权负责业务与用户鉴权**：Server 仅验证 Host 的 P-256 身份与 `room_id` 绑定关系，不对 Client 设房间密码或登录墙。
4. **防重放签名**：Host 注册时必须对 `sha256|timestamp` 使用 P-256 私钥签名，Server 校验时间窗（默认 ±60s）。
5. **通道分层与分片**：DataChannel 必须拆分控制信道（`rpc`）与独立流式信道（`stream:<id>`），单帧 Payload 严格 ≤ 16KB，并强制实现 `bufferedAmount` 背压控制。
6. **大文件防 OOM（仅支持 Chromium）**：浏览器端大文件下载直接依赖 File System Access API（`window.showSaveFilePicker`）流式落盘；**不实现降级方案**，在不支持的浏览器中直接返回明确错误。
7. **SPA 路由回退**：静态资源未命中且路径不含常见文件后缀时，回退返回 `index.html`；系统保留路径统一位于 `/_p2p/*` 下。

## 2. 项目目录与模块约定

* `cmd/server`：Server 可执行入口，仅负责参数解析、装配依赖与优雅退出。
* `cmd/host`：Host 可执行入口，提供 `keygen`、`publish` 与 `run` 子命令。
* `internal/auth`：P-256 密钥对（PEM 读写）、压缩公钥编码（`host_id`）、防重放签名与验签逻辑。
* `internal/bundle`：前端目录打包为确定性 Zip、SHA-256 计算、Zip 炸弹与 Zip Slip 路径穿越防护、基于 SHA-256 的内容寻址缓存（CAS）。
* `internal/filesvc`：Host 侧沙盒化只读文件浏览、防解压炸弹缩略图预览与流式下载 RPC 服务。
* `internal/protocol`：Server/Host/Client 信令与注册 JSON 消息体定义。
* `internal/room`：`room_id ↔ host_id` 绑定查询与在线房间会话管理。
* `internal/rpc`：DataChannel `rpc` 控制信道 ≤16KB 二进制分片重组器、请求-响应多路复用、服务端推送与 Host 鉴权中间件。
* `internal/p2p`：Host 侧纯 STUN WebRTC `PeerConnection` 生命周期管理、Trickle ICE 协调与 `bufferedAmount` 背压发送器。
* `internal/server`：HTTP 路由（子域名解析、静态托管、SPA 回退、Host 上传）与信令转发处理器。
* `internal/ws`：轻量 RFC 6455 WebSocket 实现（服务端与客户端，零外部依赖）。
* `sdk/`：浏览器端零依赖原生 ES Module 基础库（`p2p-sdk.js`）及其自动化测试。
* `docs/`：权威设计与阶段文档，任何协议或架构变更必须同步更新对应文档。

## 3. 编码与测试规范

* **Go 版本**：目标 Go 1.22+，优先使用标准库；阶段一禁止引入非必要第三方依赖。
* **并发安全**：房间表、信令连接映射与缓存写入必须具备并发安全保护（`sync.RWMutex` / 原子操作），且写文件需先写临时目录再原子 `Rename`。
* **安全校验**：
  * 校验上传 Zip 的实际 SHA-256 是否与声明值一致。
  * 限制压缩包大小（默认 50MB）与解压总大小（默认 200MB）。
  * 严格校验解压路径不能逃逸出目标目录。
* **测试要求**：每个 `internal/*` 包必须配备单元测试，核心链路（注册、缓存命中/未命中上传、SPA 回退、信令转发）必须有端到端测试。
* **提交规范**：按功能阶段提交清晰的 Conventional Commits（如 `docs: ...`、`feat(phase1): ...`）。
