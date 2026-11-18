# dsh-webrtc-server

纯 Go 标准库编写的 `deepseek-harness` 公网静态网关与 `1:N` 房间 WebRTC 信令搭桥服务（**零 Node.js 依赖、零第三方 Go 包依赖**）。

## 核心特性

1. **纯 Go 原生编译**：仅依赖 Go 标准库，无需在服务器端安装 Node.js 或任何 `@deepseek-ai/*` 包。
2. **零用户鉴权状态**：用户访问 `https://xxx.com/room_A#token=123ABC` 时，`#token=123ABC` 仅保留在浏览器本地，绝不发送给 Server；所有 Token 校验均由目标房间的 `Host` 完成。
3. **1:N 房间自动注册与静态缓存**：
   - 任意 `Host` 连接 `wss://xxx.com/_signal?role=host&room=room_A` 即可注册房间并上报脱敏的 `index.html` 启动壳。
   - 浏览器请求 `/plugins/*` 或 `/assets/*` 时，Server 自动按需从在线 `Host` 拉取一次并在内存中长效缓存（`immutable`），也支持通过 `-static ./dist` 指定静态目录。

## 编译与运行

```bash
# 直接运行
go run ./cmd/dsh-signal-server -addr :8080

# 编译为静态单二进制文件
make build
./bin/dsh-signal-server -addr :8080
```
