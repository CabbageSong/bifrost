# Starbase (dsh-webrtc-server)

纯 Go 标准库编写的通用多服务 WebRTC 信令搭桥与静态资源网关服务（**零 Node.js 依赖、零第三方 Go 包依赖**）。

## 核心特性

1. **多元化服务支持（Decoupled Frontend）**：
   - Server 本身不预置任何特定业务（如 DeepSeek Harness）的前端静态文件。
   - 任何业务服务的 Host 在连接信令并注册房间时，动态提供各自的前端静态资源（支持启动时自动预热缓存与按需持久化），实现一套信令网关复用给多种 WebRTC 服务。
2. **纯 Go 原生编译**：仅依赖 Go 标准库，体积小巧（~5MB），跨平台静态链接。
3. **零用户鉴权泄露设计**：URL 中的 Hash Token（如 `#token=...`）保留在本地，信令阶段为端到端 P2P 协商，便于后续统一接入多服务鉴权。
4. **单房间资源隔离与长效缓存**：
   - 每个 Room 拥有独立的静态资源命名空间与缓存池，多房间、多服务互不干扰。
   - 首次注册时自动发起单飞预热（singleflight pre-warm），减少客户端首屏冷启动等待。

## 编译与运行

```bash
# 本地运行
go run ./cmd/starbase -addr :8080

# 编译为静态单二进制文件
make build
./bin/starbase -addr :8080
```
