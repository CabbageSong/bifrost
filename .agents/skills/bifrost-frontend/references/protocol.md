# Bifrost Wire Protocol Reference

Source of truth in this repository:
- Gateway signaling, routing, static cache: [hub.go](../../../../internal/hub/hub.go), [room.go](../../../../internal/hub/room.go)
- WebSocket server limits & ping interval: [conn.go](../../../../internal/ws/conn.go)
- Device JWT verification: [jwt.go](../../../../internal/auth/jwt.go)
- Reference Host + Browser Client: `@dsh-plugin/webrtc-p2p` (`src/shared/protocol.ts`, `src/index.ts`, `src/client/index.ts`)

---

## 1. Signaling WebSocket Endpoints

Bifrost upgrades WebSocket connections on three equivalent paths:
- `/_signal` (canonical)
- `/ws`
- `/ws/connect`

### Query parameters

| Role | URL query | Notes |
|---|---|---|
| Authenticated Host | `?token=<ES256_JWT>` | Room ID is resolved from the device registered in Bifrost's store. |
| Unauthenticated Host | `?role=host&room=<roomId>` | Only allowed when admin Passkey is **not** initialized and zero devices are registered; otherwise returns `401 Unauthorized`. |
| Browser Client (subdomain) | `?role=client` | Gateway extracts `<roomId>` from the `Host` header (e.g. `room_a.example.com`, `demo.localhost:10000`). |
| Browser Client (explicit) | `?role=client&room=<roomId>` | Used by standalone frontends deployed outside the gateway's subdomains. |

Notes:
- **Origin policy:** Bifrost's `ws.Upgrade` does not restrict the `Origin` header, allowing cross-origin standalone frontends to connect.
- **Heartbeat & Limits:** Gateway sends a WS Ping every `25s` (`ws.PingInterval`), write timeout `60s` (`ws.WriteWait`), max single WS message payload `64 MiB` (`maxFramePayload`).

---

## 2. Signaling Envelope (`SignalEnvelope`)

Every text frame on the signaling WebSocket is a JSON object:

```json
{
  "type": "string",
  "roomId": "string (optional)",
  "clientId": "string (optional)",
  "fromClientId": "string (optional)",
  "targetClientId": "string (optional)",
  "reqId": "string (optional)",
  "payload": {},
  "code": "string (optional)",
  "message": "string (optional)"
}
```

Routing rules in [hub.go](../../../../internal/hub/hub.go):
- **Client → Host:** Gateway overwrites `roomId` and `fromClientId` (e.g. `"c_14"`) and forwards to the room's Host.
- **Host → Client:** Any non-`static:*` message with a non-empty `targetClientId` has `roomId` populated and is forwarded to that client.

### Gateway control & static messages

| `type` | Direction | Payload / fields |
|---|---|---|
| `registered` | Gateway → Host | `roomId`: canonical room ID assigned to the Host. |
| `welcome` | Gateway → Client | `roomId`: canonical room ID; `clientId`: assigned client ID (e.g. `"c_1"`). |
| `static:index` | Host → Gateway | `payload: { html: string, files?: Array<{ path, contentType, cache, bodyBase64 }> }`. Triggers background pre-warming of local `src="..."`/`href="..."` paths found in `html`. |
| `static:files` | Host → Gateway | `payload: { files: Array<{ path, contentType, cache, bodyBase64 }> }`. Batch pre-push (always stored as immutable by gateway; see [host-contract.md](host-contract.md)). |
| `static:req` | Gateway → Host | `reqId`, `payload: { path }` (raw `r.URL.RequestURI()`, including query string). 60s timeout. |
| `static:res` | Host → Gateway | `reqId`, `payload: { status, contentType, cache, bodyBase64 }`. |
| `client_left` | Gateway → Host | `roomId`, `fromClientId`. |
| `host_disconnected` | Gateway → Client | `roomId`. Gateway closes client WS afterward. |
| `error` | Gateway → Peer | `code`, `message`. Codes: `ROOM_NOT_FOUND`, `HOST_OFFLINE`, `HOST_REPLACED`. |

---

## 3. Relay Mode Messages (WebSocket Tunnel)

Clients immediately initiate `relay:auth` upon receiving `welcome` so API calls work without waiting for ICE/STUN:

| `type` | Direction | `payload` |
|---|---|---|
| `relay:auth` | Client → Host | `{ token: string, interactions?: "answer" \| "none" }` |
| `relay:auth_ok` | Host → Client | `{ roomId: string }` |
| `relay:auth_err` | Host → Client | `{ message: string }` (Client clears stored token & switches to `auth-failed`) |
| `relay:http:req` | Client → Host | `http:req` object (see §6) |
| `relay:rpc:req` | Client → Host | `rpc:req` or `http:req` object |
| `relay:rpc:abort` | Client → Host | `{ t: "rpc:abort", id: string }` |
| `relay:rpc:res` | Host → Client | `http:res` or `rpc:res` object (gateway also passes `relay:http:res`) |
| `relay:http:res` | Host → Client | `http:res` object (accepted identically by client) |
| `relay:mux` | Bidirectional | `mux:*` object (see §7) |

---

## 4. WebRTC P2P Handshake & Authentication

In parallel with `relay:auth`, if `RTCPeerConnection` is available and `p2p !== false`, the client opens a P2P peer connection:

### Negotiated DataChannels

Both Client and Host create the exact same three pre-negotiated ordered DataChannels (`binaryType = "arraybuffer"`):

| Channel ID | Label | Options | Purpose |
|---|---|---|---|
| `0` | `dsh-rpc` | `{ negotiated: true, id: 0, ordered: true }` | Auth handshake, `http:req`/`http:res`, `rpc:req`/`rpc:res` |
| `1` | `dsh-mux` | `{ negotiated: true, id: 1, ordered: true }` | Multiplexed streams (`mux:*`) |
| `2` | `dsh-blob` | `{ negotiated: true, id: 2, ordered: true }` | Binary attachments for `rpc:res` |

### Offer HMAC Signature

Before sending `webrtc:offer`, the client extracts the DTLS SHA-256 fingerprint from the local offer SDP (`a=fingerprint:sha-256 <XX:YY:...>` uppercased) and signs:

```text
canonicalRoom = welcome.roomId || configuredRoom
message       = `${canonicalRoom}:${fingerprint}:${timestamp}:${nonce}`
sig           = hex(HMAC-SHA256(key = token, message))
```

1. **Client → Host (`webrtc:offer`):** `payload: { sdp, timestamp, nonce, sig }`.
2. **Host verification:**
   - Reject if `|Date.now() - timestamp| > 60000` ms.
   - Verify `sig` with constant-time compare (`timingSafeEqual`) against `canonicalRoom` (and `canonicalRoom.toLowerCase()` in case a DNS host lowercased it).
   - On failure, send `webrtc:reject` (`payload: { code: "INVALID_TOKEN", message }`).
   - If the Host does not support WebRTC, send `webrtc:reject` with `code: "P2P_UNSUPPORTED"` (client closes `RTCPeerConnection` and stays on WS relay).
3. **Host → Client (`webrtc:answer`):** `payload: { sdp }`.
4. **ICE Exchange (`webrtc:ice`):** `payload: { candidate }` in both directions (buffered until `setRemoteDescription` completes).
5. **DataChannel Auth (over `dsh-rpc`):**
   - Once `dsh-rpc` opens, client sends `{ t: "auth", token, interactions: "answer" }`.
   - Host replies `{ t: "auth_ok", roomId }` or `{ t: "auth_err", message }`.
   - Once `auth_ok` is received, `bifrost-transport.js` upgrades subsequent `transport.fetch()` calls to `dsh-rpc` and emits status `p2p`. Even if the signaling WebSocket later closes, P2P stays active until the DataChannel or PeerConnection fails.

---

## 5. 16-Byte DataChannel Binary Framing (`"DS"` v1)

Every message sent over `dsh-rpc`, `dsh-mux`, and `dsh-blob` is split into chunks of at most `60 KiB` (`61440` bytes) to stay within the 64 KiB WebRTC SCTP limit. Each chunk is prefixed with a 16-byte big-endian header:

```text
Offset  Size  Field         Value / Meaning
0       2     magic         0x4453 ("DS")
2       1     version       0x01
3       1     flags         bit 0 (0x01): FLAG_IS_STRING (UTF-8 text/JSON)
                            bit 1 (0x02): FLAG_IS_DEFLATE (zlib deflate compressed)
                            bit 2 (0x04): FLAG_IS_ABORTED (discard inflight msgId)
4       4     msgId         uint32 big-endian
8       4     chunkIndex    uint32 big-endian (0 .. totalChunks - 1)
12      4     totalChunks   uint32 big-endian (>= 1)
16      N     payload       0 .. 61440 bytes
```

- **Backpressure:** `dc.bufferedAmountLowThreshold = 256 * 1024` (256 KiB); sender awaits `bufferedamountlow` whenever `dc.bufferedAmount + frame.byteLength > 1024 * 1024` (1 MiB).
- **Deflate compression:** Host (`@dsh-plugin/webrtc-p2p`) compresses JSON payloads `>= 1024` bytes using Node `zlib.deflateSync` (zlib format, RFC 1950) and sets `FLAG_IS_STRING | FLAG_IS_DEFLATE`. Browser decodes using `new DecompressionStream('deflate')`.

---

## 6. HTTP Tunnel Messages (`http:req` / `http:res`)

Carried either inside `relay:http:req` / `relay:rpc:res` (WS relay) or as JSON frames on `dsh-rpc` (P2P).

**Request (`http:req`):**
```json
{
  "t": "http:req",
  "id": "h_1",
  "path": "/api/echo?foo=1",
  "method": "POST",
  "headers": { "content-type": "application/json" },
  "bodyBase64": "eyJ0ZXh0IjoiaGkifQ=="
}
```
- `path` is always root-relative (`pathname + search`).
- `bodyBase64` is empty string `""` for `GET`/`HEAD` or empty bodies.

**Response (`http:res`):**
```json
{
  "t": "http:res",
  "id": "h_1",
  "status": 200,
  "headers": { "content-type": "application/json; charset=utf-8" },
  "body": "{\"ok\":true}",
  "bodyBase64": "(optional base64 alternative for binary payloads)"
}
```
`bifrost-transport.js` prefers `bodyBase64` if non-empty, otherwise uses `body` (or empty string), strips hop-by-hop `content-encoding`/`content-length`, and constructs a standard `Response`.

---

## 7. Mux Streams & RPC (Advanced / `@dsh-plugin/webrtc-p2p` Compatibility)

The bundled [bifrost-transport.js](../assets/template/bifrost-transport.js) implements `http:req` / `http:res` so standard REST/fetch frontends work out of the box with zero backend rewrites. If your Host uses `@dsh-plugin/webrtc-p2p` (or implements streaming RPC), the `dsh-mux` channel (`id: 1`) and `relay:mux` envelope also support bidirectional streams:

- `mux:open`: `{ t: "mux:open", sid, ep, p }` (Client → Host)
- `mux:up`: `{ t: "mux:up", sid, d }` (Client → Host; Host enforces `MAX_STREAM_INBOX_BYTES = 256 KiB`)
- `mux:down`: `{ t: "mux:down", sid, d }` (Host → Client)
- `mux:end`: `{ t: "mux:end", sid }` (Host → Client)
- `mux:err`: `{ t: "mux:err", sid, e: { code, message, details } }` (Host → Client)
- `mux:close`: `{ t: "mux:close", sid }` (Client → Host)
- `rpc:req` / `rpc:res` / `rpc:abort`: `{ t: "rpc:req", id, ep, p }` → `{ t: "rpc:res", id, ok, d?, e?, att? }` (with binary attachments extracted onto `dsh-blob`, `id: 2`).
