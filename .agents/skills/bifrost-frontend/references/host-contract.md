# Bifrost Host Contract Reference

A **Host** is the application server running on a private machine or container. To support one frontend codebase across **direct** (local HTTP), **bifrost** (gateway P2P/relay), and **standalone** deployments, the Host must fulfill the contract below.

Reference implementations:
- Development Host (Python stdlib, WS relay): [dev_host.py](../scripts/dev_host.py)
- Production Host (Node/TypeScript, WebRTC P2P + WS relay + device JWT): `@dsh-plugin/webrtc-p2p` (`src/index.ts`, `src/crypto/device.ts`)

---

## 1. Local HTTP Server (Direct Mode & Internal Replay)

1. Serve the frontend directory (starting with `index.html` at `/`) and the app's `/api/*` endpoints from one origin (or reverse proxy).
2. Send accurate `Cache-Control` headers on static files:
   - `/`, `/index.html`, `/config.js` → `no-store` (or `no-cache`).
   - Unhashed mutable files (`/app.js`, `/bifrost-transport.js`, `/styles.css`) → `no-cache` (never `immutable` or `max-age > 0`).
   - Content-hashed bundler outputs (`/assets/index-BzX3k9aQ.js`) or `?v=<hash>` → `public, max-age=31536000, immutable`.
3. **Standalone direct-mode CORS (optional):** If a standalone frontend on another origin accesses the Host directly (`mode: "direct", apiBase: "https://..."`), answer `OPTIONS` preflights and return `Access-Control-Allow-Origin` on `/api/*`. In Bifrost mode, CORS on the Host is unnecessary because requests travel inside the tunnel.

---

## 2. Gateway Connection & Device Authentication

1. Connect via WebSocket to `wss://<gateway-host>/_signal` (or `ws://...` in local dev).
2. **Room ID constraints** (`validRoomRe` in [hub.go](../../../../internal/hub/hub.go)):
   - Must match `^[a-zA-Z0-9_-]{1,64}$`.
   - Cannot be a reserved name: `plugins`, `assets`, `static`, `admin`, `qwe`, or the configured `-admin-path`.
   - Subdomain prefixes `c`, `www`, `admin`, `qwe`, `api`, `ws`, `signal`, `sig`, `bifrost` are treated as gateway root hosts unless explicitly registered as a room/device.
3. **Auth modes:**
   - **Production (Passkey initialized or ≥ 1 device registered):** Host generates a persistent ECDSA P-256 (`prime256v1`) keypair, prints its public key (uncompressed SEC1 hex `04||X||Y` or SPKI PEM) for registration in `/qwe`, and connects with `?token=<ES256_JWT>`:
     - Header: `{ "alg": "ES256", "typ": "JWT" }` (IEEE P1363 64-byte `R||S` signature).
     - Claims: `{ "iss": "<device_pubkey>", "iat": now, "exp": now + 60, "jti": "<uuid>" }`.
     - Rules enforced by [jwt.go](../../../../internal/auth/jwt.go): `exp - iat <= 300s`, clock skew `±30s`, single-use `jti` anti-replay cache.
   - **Dev / unauthenticated gateway:** `?role=host&room=<roomId>`. Accepted **only** while admin Passkey is uninitialized and no devices exist; otherwise Bifrost rejects with HTTP `401`.
4. Wait for `{ "type": "registered", "roomId": "..." }` from the gateway before pushing `static:index`. Use `registered.roomId` as the canonical room ID for HMAC verification.

---

## 3. Static Asset Delivery to Gateway

### `static:index`
Immediately after receiving `registered`, read the raw `index.html` and send:

```json
{
  "type": "static:index",
  "payload": {
    "html": "<!doctype html>\n<html>\n<head>..."
  }
}
```

Gateway behavior ([hub.go](../../../../internal/hub/hub.go)):
- Calls `ensureBaseHref` (inserts `<base href="/">` after `<head>` if no `<base ` exists) and stores `rm.indexHTML`.
- Never caches `index.html` to disk (`Cache-Control: no-store` on `GET /`).
- On `GET /` for `<room>.<base-domain>`, replaces `<base href="./">` with `<base href="/">` and inserts `<script>window.__BIFROST_ROOM__="<room>";</script>` right after `<head>`.
- Starts background `prewarmAssetsFromHTML`: scans `src="..."` and `href="..."` attributes in `html` (ignoring `http://`, `https://`, `//`) and pulls each local asset via `static:req`.

> **Gotcha on `static:index.files` and `static:files`:** In [hub.go](../../../../internal/hub/hub.go), any file pre-pushed inside `static:index.payload.files` or `static:files` is unconditionally stored with `Cache: "public, max-age=31536000, immutable"` (ignoring `f.Cache`). Only pre-push content-hashed immutable bundles that way; let mutable files (`config.js`, `app.js`) load on demand via `static:req`.

### `static:req` / `static:res`
When Bifrost sends `{ "type": "static:req", "reqId": "a_1", "payload": { "path": "/app.js" } }`:

1. **Block private/API routes:** `static:req` is unauthenticated public traffic. Return `404` for `/api/*` (or anything requiring the room token).
2. **Return exact `StaticAssetResponse`:**
   ```json
   {
     "type": "static:res",
     "reqId": "a_1",
     "payload": {
       "status": 200,
       "contentType": "text/javascript; charset=utf-8",
       "cache": "no-cache",
       "bodyBase64": "..."
     }
   }
   ```
3. **Follow gateway caching rules (`isCacheableAsset` in [hub.go](../../../../internal/hub/hub.go)):**
   - Gateway persists the asset in RAM + `-cache-dir/<roomId>/` ONLY when `status === 200` and `cache` contains `immutable` or `max-age=N` (`N > 0`) without `no-store`, `no-cache`, `must-revalidate`, or `private`.
   - Any other `Cache-Control` (or empty string) prevents gateway caching so updated files are picked up immediately.
   - Timeout is `60s` per `static:req`.

---

## 4. Client Auth & Request Tunneling

For each `fromClientId`, the Host tracks authentication state (cleared on `client_left`):

1. **Authenticate before executing `http:req` / `rpc:req` / `mux:*`:**
   - **Relay:** verify `relay:auth.payload.token` with constant-time compare (`timingSafeEqual` / `hmac.compare_digest`); respond with `relay:auth_ok` or `relay:auth_err`.
   - **WebRTC Offer:** verify `webrtc:offer` timestamp (`±60s`) and HMAC-SHA256 signature (`${roomId}:${fingerprint}:${timestamp}:${nonce}`); respond with `webrtc:answer` (or `webrtc:reject` with `code: "INVALID_TOKEN"` on bad HMAC, or `code: "P2P_UNSUPPORTED"` if the Host is relay-only).
   - **DataChannel:** verify `dsh-rpc` `{ t: "auth", token }` with constant-time compare; respond with `{ t: "auth_ok" }` or `{ t: "auth_err" }`.
2. **Execute `http:req`:**
   - Dispatch `(method, path, headers, body)` to the Host's internal HTTP/API handler (strip hop-by-hop headers like `host`, `content-length`, `accept-encoding`, `connection`).
   - Do **not** use `fetch(localUrl)` with `body` for `GET`/`HEAD` requests.
   - Respond with `http:res` (`{ t: "http:res", id, status, headers, body | bodyBase64 }`). Use `bodyBase64` for binary responses (`images`, `wasm`, file downloads) so UTF-8 decoding doesn't corrupt bytes.
3. **Reconnect resilience:**
   - When the Host restarts and reconnects to Bifrost, the gateway sends `registered` again. The Host **must** re-send `static:index` on every `registered` event (and re-warm/re-serve uncached assets on demand).
   - Gateway sends `host_disconnected` to active clients when the Host WS drops; clients automatically reconnect with exponential backoff.
