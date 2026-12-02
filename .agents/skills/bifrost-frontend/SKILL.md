---
name: bifrost-frontend
description: >-
  Use when writing, porting, or debugging a web frontend that is delivered through the Bifrost
  WebRTC gateway (https://<room>.<base-domain>/) and should ALSO run unchanged from the Host's own
  local HTTP server or from an independent static deployment (CDN / Pages / nginx). Covers the
  dual-mode API transport (direct fetch vs WebRTC DataChannel / WebSocket relay), index.html rules
  imposed by the gateway, cache-header rules, #token handling, standalone config, and how to verify
  both modes locally with the bundled dev host.
---

# Bifrost Frontend

One frontend codebase, any deployment:

| Mode | Page served by | API calls go | Detected by |
|---|---|---|---|
| **direct** | Host's own HTTP server, `python -m http.server`, any static server | `fetch(apiBase + path)` | no room known |
| **bifrost** | Bifrost gateway at `https://<room>.<domain>/` (assets pulled from the Host over WS and cached) | WebRTC DataChannel (P2P), falling back to a WebSocket relay through `/_signal` | gateway injects `window.__BIFROST_ROOM__` |
| **standalone** | anywhere, with a `config.js` | through Bifrost (`signalUrl` + `room`) or direct (`apiBase`, Host needs CORS) | `window.__BIFROST_CONFIG__` or `?room=` |

The only thing that differs between modes is **how API requests travel**. Everything goes through
one function, `transport.fetch()`, with the same signature as `window.fetch`.

## Starting a new frontend

1. Copy the template into the app's web root:
   `cp -r .agents/skills/bifrost-frontend/assets/template/* <web-root>/`
   - [bifrost-transport.js](assets/template/bifrost-transport.js): drop-in transport, no dependencies, ES module. Don't fork its wire format.
   - [index.html](assets/template/index.html), [app.js](assets/template/app.js), [config.js](assets/template/config.js), [styles.css](assets/template/styles.css): a minimal working app.
2. Build the UI on top of `app.js`. Any framework works (Vite/React/Vue/Svelte). In a bundler, import `bifrost-transport.js` as a module. Make the transport a singleton and wrap `transport.fetch` in your API client.
3. Verify both modes (see [Verify](#verify)) before you call the work done.

For porting an existing frontend, apply the [hard rules](#hard-rules) one by one. Most of the work
is replacing every `fetch('/api/…')`, `EventSource` and `new WebSocket()` call.

## Hard rules

These come from how the gateway works ([hub.go](../../../internal/hub/hub.go)). Breaking one usually works locally and fails only behind Bifrost.

1. **All API traffic goes through `transport.fetch`.** In bifrost mode a raw `fetch('/api/x')` goes to the gateway, which treats it as a static asset request and (correctly) gets a 404. API paths start with `/api/` and are root-absolute.
2. **No `EventSource`, no page-opened `WebSocket`, no long-polling with held responses.** The tunnel carries request/response pairs only. Use short polling via `transport.fetch`. If you need streaming, see the mux channel in [protocol.md](references/protocol.md#mux-streams).
3. **`index.html` head must look like the template:**
   - a literal, attribute-free `<head>` tag. The gateway inserts `<script>window.__BIFROST_ROOM__=…</script>` right after the first `<head>` byte match. With `<head data-x>` it gets prepended before `<!doctype>`, which puts the page in quirks mode.
   - `<base href="./">` byte-for-byte. It stays relative for subpath/standalone deploys, and the gateway rewrites the first literal occurrence to `<base href="/">`. Never write those literal tag strings inside comments or inline scripts that come before the real tags.
   - All asset URLs relative (`./app.js`) or root-absolute (`/assets/x.js`), with no absolute origins. Bifrost serves each room at its subdomain root.
4. **Cache-Control decides correctness, not just speed.** The gateway caches an asset **permanently (RAM + disk, survives restarts, keyed by path+query)** when the Host answers `immutable` or `max-age>0`:
   - content-hashed files (`index-BzX3k9aQ.js`) or `?v=<hash>` URLs → `public, max-age=31536000, immutable`
   - everything else (`app.js`, `config.js`) → `no-cache` or `no-store`. If you mark an unhashed file immutable, it stays stale forever, and the only fix is wiping the gateway's `-cache-dir/<room>/`.
   - `index.html` is pushed by the Host (`static:index`) and always served `no-store`. After a frontend change the Host must re-push it (reconnect/restart the Host).
5. **Avoid reserved paths** in the app: `/_signal`, `/ws`, `/ws/connect`, `/_healthz`, the admin path (`/qwe`, `/api/qwe`). Rooms named `plugins|assets|static|admin|qwe` are invalid.
6. **Token stays in the URL hash.** Users open `https://<room>.<domain>/#token=XYZ`. The transport moves it to `sessionStorage`/`localStorage` (`bifrost_token:<room>`) and strips it from the address bar. Never put it in `?query`, in a cookie, or in a header to the gateway. Note: in relay mode the token is sent inside the relay WebSocket (`relay:auth`), so the gateway operator can see it. P2P auth only sends an HMAC over the signaling path. Treat the gateway as trusted, or rely on P2P only.
7. **Never read `signalUrl` from the page URL.** A crafted link could then send the token to an attacker's server. It may come only from `config.js`, from code, or from the same-origin default.
8. **Subresources are fetched lazily through the Host's WebSocket** (60 s timeout, ~33 % base64 overhead). The gateway pre-warms only `src=`/`href=` URLs it finds literally in `index.html`. Keep the critical path small and referenced from `index.html`. Code-split chunks load on demand.
9. **Response bodies:** the Host returns either `body` (UTF-8 text) or `bodyBase64`. The reference dsh Host only returns `body` (it uses `resp.text()`), so binary downloads through it get corrupted. Base64-encode binary in JSON, or make sure your Host sends `bodyBase64`.
10. **SPA routing:** behind Bifrost only `/` receives `window.__BIFROST_ROOM__` injection and `<base href="/">` rewriting ([hub.go](../../../internal/hub/hub.go)). A deep link like `/settings` hits the Host's `static:req` asset path directly—so reloading `/settings` would lack `__BIFROST_ROOM__`. Use **hash routing** (`#/settings`), which also works identically in subpath standalone deployments. (Note: `dev_host.py` returns `index.html` for extension-less paths to aid direct-mode testing.)

## Transport API

```js
import { createTransport } from './bifrost-transport.js'
const transport = createTransport({ promptToken: false })   // options override config.js
await transport.fetch('/api/items', { method: 'POST', body: JSON.stringify(x), headers: { 'content-type': 'application/json' } })
transport.onStatus(({ state }) => …)  // direct | connecting | relay | p2p | reconnecting | need-token | auth-failed | closed
transport.setToken(t)                  // after need-token / auth-failed; reconnects
transport.mode                         // 'direct' | 'bifrost'
```

Options (and `window.__BIFROST_CONFIG__` keys): `mode`, `room`, `signalUrl`, `apiBase`, `iceServers`, `p2p` (false = relay only), `promptToken`, `connectTimeoutMs`, `requestTimeoutMs`, `eager`.
Errors carry `err.code`: `AUTH_FAILED`, `NEED_TOKEN`, `CONNECTION_LOST`, gateway codes `ROOM_NOT_FOUND` / `HOST_OFFLINE`. The UI must handle `need-token` and `auth-failed` (show a token form), and show `reconnecting`. Requests in flight fail with `CONNECTION_LOST`, and new requests wait for the reconnect.

## Standalone deployment

Deploy the same files to any static host and set `config.js` (served `no-store`):

```js
window.__BIFROST_CONFIG__ = { signalUrl: 'wss://c.example.com/_signal' }   // room via ?room=<id> or `room:`
// or: { mode: 'direct', apiBase: 'https://host.lan:8080' }                  // Host must send CORS headers
```

Bifrost doesn't check the WebSocket `Origin`, so cross-origin signaling works. `?room=` only works
for standalone pages: on the gateway, room pages must be opened via the subdomain, because the gateway root `/` always serves its fallback page.

## Verify

Run all three checks. Steps 2–3 need Go (or `podman run golang:1.22-alpine`) to build Bifrost.

1. **Direct:** `python3 .agents/skills/bifrost-frontend/scripts/dev_host.py --root <web-root> --port 18080`, open `http://127.0.0.1:18080/`, check the status pill shows `direct` and API calls work. Pass `--api-upstream http://127.0.0.1:<port>` to proxy `/api/*` to the real backend instead of the demo API.
2. **Bifrost:** use a throwaway gateway (the dev host connects unauthenticated, and Bifrost only allows that before any passkey/device is registered):
   ```bash
   go run ./cmd/bifrost -addr 127.0.0.1:10000 -data-dir /tmp/bf_dev/data -cache-dir /tmp/bf_dev/cache
   python3 .agents/skills/bifrost-frontend/scripts/dev_host.py --root <web-root> --port 18080 \
       --signal ws://localhost:10000/_signal --room demo --token 123ABC
   ```
   Open the URL it prints (`http://demo.localhost:10000/#token=123ABC`; browsers resolve `*.localhost` to loopback). Expect status `relay`: the dev host is relay-only and rejects WebRTC offers. With a real Host (`@dsh-plugin/webrtc-p2p`) expect `p2p`. Watch the dev host log: every `static …` line shows the Cache-Control the gateway received. Only hashed files should say `immutable`.
   * **Quick CLI check:** `curl -s -H 'Host: demo.localhost:10000' localhost:10000/ | head` must show `window.__BIFROST_ROOM__="demo"` and `<base href="/">`.
   * **End-to-end automated check:** with Bifrost and `dev_host.py` running as above, run a quick Node check (or browser test) exercising `direct`, `bifrost`, and `standalone` modes.
3. **Standalone:** serve the web root from another port (e.g. `python3 -m http.server 18081 --directory <web-root>`) with `config.js` set to `{ signalUrl: 'ws://localhost:10000/_signal' }` and open `http://127.0.0.1:18081/?room=demo#token=123ABC`. (Keep `config.js` uncached with `no-store` / `no-cache`.)
4. Test a wrong token (form appears), and test killing/restarting the dev host (`reconnecting` → recovers).

If you change frontend files while testing via Bifrost, restart the dev host so it re-pushes `index.html`. If something immutable went stale, delete `/tmp/bf_dev/cache/demo/`.

## References

- [references/protocol.md](references/protocol.md): signaling envelopes, DataChannel framing, auth/HMAC, relay messages, mux streams. Read it when you change the transport or write a Host.
- [references/host-contract.md](references/host-contract.md): what a Host must implement so this frontend works (static:index / static:req, cache headers, auth, http:req). Read it when writing or debugging the Host side.
- Reference implementation (production Host + browser client): `@dsh-plugin/webrtc-p2p` (`src/index.ts`, `src/client/index.ts`, `src/shared/protocol.ts`).
