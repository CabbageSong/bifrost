# 前端 SDK 与传输协议规范

本文档面向基于 `p2p-web` 进行原生前端开发的开发者，定义信令协议、DataChannel 传输帧格式、`p2p-sdk.js` 接口规范与前端开发指引。

## 1. 信令与注册协议（Server 侧）

所有信令消息均采用 UTF-8 JSON 格式经由 WebSocket 传输。

### 1.0 管理员动态房间管理通道

Server 启动时通过 `-admin-pubkey` 指定 P-256 管理员公钥，所有管理接口均强制校验管理员私钥签名（含 `±60s` 时间窗与防重放）。

**管理员绑定 / 更新 Room：`POST /_p2p/admin/rooms`**
```json
{
  "room_id": "demo",
  "host_id": "<compressed P-256 public key hex>",
  "mode": "p2p",
  "timestamp": 1733200000,
  "signature": "<ECDSA ASN.1/DER signature unpadded base64url>"
}
```
`mode` 为可选约束字段：`""`（不限制，兼容 `p2p` 与 `static`）、`"p2p"` 或 `"static"`。
签名原文固定为：`"admin-bind|" + room_id + "|" + host_id + "|" + mode + "|" + strconv.FormatInt(timestamp, 10)`，使用 SHA-256 摘要与管理员 P-256 私钥签名。

**管理员解绑 Room：`POST /_p2p/admin/rooms/unbind`**
```json
{
  "room_id": "demo",
  "timestamp": 1733200000,
  "signature": "<ECDSA ASN.1/DER signature unpadded base64url>"
}
```
签名原文固定为：`"admin-unbind|" + room_id + "|" + strconv.FormatInt(timestamp, 10)`。

**管理员查询已绑定 Room 列表：`POST /_p2p/admin/rooms/list`**
```json
{
  "timestamp": 1733200000,
  "signature": "<ECDSA ASN.1/DER signature unpadded base64url>"
}
```
签名原文固定为：`"admin-list|" + strconv.FormatInt(timestamp, 10)`；验签通过后返回 `{"rooms": [{"room_id", "host_id", "mode", "status", "clients", "bundle_sha256", "updated_at"}]}`。

常见错误码包括：`INVALID_MESSAGE`、`INVALID_SIGNATURE`、`TIMESTAMP_EXPIRED`、`REPLAY_DETECTED`、`HOST_CONFLICT`（`409`）、`ROOM_NOT_FOUND`（`404`）。

### 1.1 Host 注册通道（`WSS /_p2p/host/register`）

**Host → Server：`register`**
```json
{
  "type": "register",
  "host_id": "<compressed P-256 public key hex>",
  "bundle_sha256": "<64-char lowercase hex>",
  "mode": "p2p",
  "timestamp": 1733200000,
  "signature": "<ECDSA ASN.1/DER signature unpadded base64url>"
}
```
`mode` 为可选字段：`"p2p"`（默认，需要长连接保活并转发 WebRTC 信令）或 `"static"`（一次性上传/激活纯静态 Room，Server 持久化至 `static_rooms.json` 后 Host 即可退出）。
签名原文固定为：`bundle_sha256 + "|" + strconv.FormatInt(timestamp, 10)`，使用 SHA-256 摘要与 P-256 私钥签名。

**Server → Host：`upload_required`（缓存未命中时）**
```json
{
  "type": "upload_required",
  "upload_token": "<one-time random token>",
  "upload_url": "/_p2p/host/bundle"
}
```
Host 随后通过 `POST /_p2p/host/bundle`（请求头携带 `X-Upload-Token: <upload_token>`，Body 为原始 Zip 字节流）完成上传。

**Server → Host：`registered`（缓存命中或上传校验通过后）**
```json
{
  "type": "registered",
  "room_id": "demo",
  "bundle_sha256": "<64-char lowercase hex>",
  "mode": "p2p"
}
```

**Server → Host：`error`**
```json
{
  "type": "error",
  "code": "INVALID_SIGNATURE",
  "message": "signature verification failed"
}
```
常见错误码包括：`INVALID_MESSAGE`、`HOST_NOT_BOUND`、`MODE_NOT_ALLOWED`、`INVALID_SIGNATURE`、`TIMESTAMP_EXPIRED`、`REPLAY_DETECTED`、`UPLOAD_FAILED`。

### 1.2 Client 信令通道（`WSS /_p2p/signal`）

Client 访问子域名 `https://{room_id}.example.com` 后，连接同域 `wss://{room_id}.example.com/_p2p/signal`。

若目标房间为纯静态无 P2P 模式（`mode: "static"`），Server 将直接返回 `error` 消息（`"code": "P2P_DISABLED"`）并关闭连接；若房间未绑定则返回 `ROOM_NOT_FOUND`，若 P2P Host 当前离线则返回 `ROOM_OFFLINE`。

**Server → Client：`ready`**
```json
{
  "type": "ready",
  "client_id": "c_8f3a1b2c",
  "room_id": "demo",
  "ice_servers": [
    { "urls": ["stun:stun.l.google.com:19302"] }
  ]
}
```

**双向透明转发消息（Client ↔ Server ↔ Host）**：
Server 在转发给 Host 时自动注入 `client_id`；Host 回复时携带 `client_id`，Server 据此路由给对应 Client。

```json
{
  "type": "offer",
  "client_id": "c_8f3a1b2c",
  "sdp": "..."
}
```
支持的转发类型：`offer`、`answer`、`ice_candidate`、`client_disconnected`（Client 断开信令时通知 Host）。

## 2. DataChannel 二进制帧规范（阶段二 / 阶段三）

单条 DataChannel 消息总长严格 **≤ 16KB**，所有多字节整数采用 Big-Endian（大端序）。

### 2.1 控制信道（Label: `rpc`）

```text
Offset  Size    Field           Description
0       1       Version         协议版本，固定为 0x01
1       1       Type            0x01=REQ, 0x02=RESP, 0x03=PUSH, 0x04=ERR, 0x05=PING, 0x06=PONG
2       1       Flags           bit0: MORE_FRAGMENTS (1=后续还有分片), bit1: IS_BINARY (0=JSON, 1=RAW)
3       1       Reserved        保留字节，填 0x00
4       4       RequestID       uint32，用于匹配 REQ 与 RESP/ERR（PUSH 为 0）
8       4       TotalLength     uint32，完整逻辑消息的总字节长度
12      4       ChunkOffset     uint32，当前分片在完整消息中的起始字节偏移
16      N       Payload         实际载荷数据（N <= 16368 字节）
```

重组完成后，各控制帧类型的逻辑载荷格式约定如下：
* `REQ` (`0x01`, `IS_BINARY=0`)：UTF-8 JSON `{"method": "<method_name>", "params": <object>}`。
* `RESP` (`0x02`)：当 `IS_BINARY=0` 时为业务结果对象的 UTF-8 JSON；当 `IS_BINARY=1` 时为原始二进制字节（SDK 侧解析为 `Uint8Array`）。
* `ERR` (`0x04`, `IS_BINARY=0`)：UTF-8 JSON `{"code": "<ERROR_CODE>", "message": "<human_readable_reason>"}`（SDK 侧还原为 `P2PError`）。
* `PUSH` (`0x03`, `RequestID=0`, `IS_BINARY=0`)：UTF-8 JSON `{"event": "<event_name>", "data": <any>}`。
* `PING` / `PONG` (`0x05` / `0x06`)：原样回显可选探测载荷。
* 安全限制：双端重组器默认限制单条逻辑控制消息最大长度 `TotalLength <= 4 MiB`，单连接并发未完成分片重组上限 `32`。

### 2.2 流式信道（Label: `stream:<stream_id>`）

先通过 `rpc` 通道协商流元数据（获取 `stream_id`、`filename`、`size`、`mime`），随后由 Client 主动创建可靠有序的独立 DataChannel（`pc.createDataChannel("stream:" + stream_id, { ordered: true })`）开始传输原始流帧：

```text
Offset  Size    Field           Description
0       1       FrameType       0x01=DATA, 0x02=EOF, 0x03=ABORT, 0x04=WINDOW_UPDATE
1       N       Payload         DATA: 原始二进制分片 (<= 16383B)
                                EOF: 可选 32 字节完整文件 SHA-256
                                ABORT: UTF-8 错误描述
                                WINDOW_UPDATE: 4 字节 uint32 Big-Endian 接收窗口增量字节数
```

* **双向背压与窗口流控**：除发送端监控 `dc.bufferedAmount`（256KB 高水位 / 64KB 低水位）外，流式通道内置应用层接收窗口流控（初始窗口 `4 MiB`，消费满 `512 KiB` 发送 `WINDOW_UPDATE` 补充信用），防止高速局域网下网络接收快于磁盘异步写入导致浏览器缓冲堆积。
* 当 `EOF` 携带 32 字节 SHA-256 时，SDK 在流式落盘的同时增量计算全文 SHA-256 并自动校验；若校验不匹配或实际字节数与声明 `size` 不一致，则调用 `writable.abort()` 丢弃残缺文件并抛出错误。
* 若客户端提前中止读取或取消保存对话框，客户端向 `stream:<stream_id>` 发送 `ABORT (0x03)` 帧并关闭通道，Host 立即释放对应的数据源句柄。

### 2.3 背压控制规范

* 低水位：`dc.bufferedAmountLowThreshold = 64 * 1024`（64KB）
* 高水位：`256 * 1024`（256KB）
* 发送端在每次 `dc.send()` 后检查 `dc.bufferedAmount >= 256 * 1024`，若超限则挂起等待 `bufferedamountlow` 事件后再继续发送。

## 3. 前端 SDK 接口设计（`p2p-sdk.js`）

```js
import { P2PClient } from './p2p-sdk.js';

const client = new P2PClient({
  signalPath: '/_p2p/signal',
  connectTimeoutMs: 15000,
});

client.on('statechange', (state) => {
  // 'connecting' | 'connected' | 'disconnected' | 'failed'
});

await client.connect();

// 1. 业务鉴权与 RPC 调用
const { token } = await client.rpc('auth.login', { user: 'admin', pass: 'secret' });
const list = await client.rpc('fs.list', { path: '/', token });

// 2. 订阅 Host 推送
client.onPush('sys.metrics', (data) => console.log(data));

// 3. 大文件流式落盘下载（仅支持 Chromium，不支持直接抛错）
downloadBtn.onclick = async () => {
  try {
    await client.downloadStream({
      method: 'fs.download',
      params: { path: '/large.iso', token },
      onProgress: ({ receivedBytes, totalBytes }) => {
        console.log(`${receivedBytes} / ${totalBytes}`);
      },
    });
  } catch (err) {
    if (err.code === 'ERR_UNSUPPORTED_BROWSER') {
      alert('大文件流式下载仅支持 Chromium 内核浏览器（Chrome / Edge）');
    }
  }
};

// 4. 通用可读流（适合实时日志或小体积自定义渲染）
const stream = await client.openReadStream('log.tail', { service: 'app', token });
for await (const chunk of stream) {
  console.log(new TextDecoder().decode(chunk));
}
```

## 4. 大文件下载防 OOM 约束（Chromium-only）

1. SDK 在调用 `downloadStream` 时，第一时间检测 `typeof window.showSaveFilePicker === 'function'`。
2. 若检测不通过，**不尝试内存 Blob 降级**，直接抛出 `P2PError('ERR_UNSUPPORTED_BROWSER', 'File System Access API is required; please use a Chromium-based browser')`。
3. 业务前端必须在用户点击事件（User Gesture）的回调中调用 `downloadStream`，以便合法弹出系统文件保存框。
4. 拿到 `FileSystemWritableFileStream` 后，SDK 按分片直接写入磁盘并及时释放内存引用，确保任意大小文件下载都不会触发浏览器 OOM。

## 5. 原生前端开发避坑指引

* **静态路径**：页面内引用脚本、样式和图标请使用相对路径（如 `./p2p-sdk.js`）或根路径，禁止占用 `/_p2p/*`。
* **小图片动态展示**：通过 RPC 拉取的小体积图片，使用 `URL.createObjectURL(new Blob([bytes], { type }))` 绑定到 `<img>`，卸载时务必调用 `URL.revokeObjectURL(url)`。
* **纯 P2P 建联失败处理**：监听 `statechange` 中的 `'failed'` 状态，明确提示用户当前网络环境可能阻止了 UDP 打洞。
