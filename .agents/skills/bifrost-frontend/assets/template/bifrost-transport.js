// bifrost-transport.js — zero-dependency, dual-mode API transport for Bifrost-hosted frontends.
//
// One frontend, three deployments:
//   direct     : page is served by the Host's own HTTP server (or any static server next to it)
//                -> API calls are plain fetch(apiBase + path).
//   bifrost    : page is served by the Bifrost gateway (https://<room>.<base-domain>/)
//                -> API calls tunnel over WebRTC DataChannel (P2P) or WebSocket relay through the gateway.
//   standalone : page is deployed anywhere (CDN, Pages, nginx) with a config.js that points at a
//                Bifrost signal URL (bifrost tunnel) or at a remote apiBase (direct, needs CORS on host).
//
// Usage:
//   import { createTransport } from './bifrost-transport.js'
//   const transport = createTransport()
//   const res = await transport.fetch('/api/hello')          // same signature as window.fetch
//   transport.onStatus(s => console.log(s.state))           // direct | connecting | relay | p2p | reconnecting | need-token | auth-failed | closed
//
// Wire protocol is documented in ../../references/protocol.md. Keep this file byte-compatible with
// @dsh-plugin/webrtc-p2p (shared/protocol.ts) when you edit it.

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

// ---- 16-byte DataChannel frame header ("DS" magic) --------------------------------------------
const HEADER_MAGIC = 0x4453
const HEADER_VERSION = 0x01
const HEADER_BYTES = 16
const MAX_CHUNK_PAYLOAD_BYTES = 60 * 1024
const HIGH_WATER_MARK_BYTES = 1024 * 1024
const LOW_WATER_MARK_BYTES = 256 * 1024
const FLAG_IS_STRING = 0x01
const FLAG_IS_DEFLATE = 0x02
const FLAG_IS_ABORTED = 0x04

const DEFAULT_ICE_SERVERS = [
  {
    urls: [
      'stun:stun.miwifi.com:3478',
      'stun:stun.chat.bilibili.com:3478',
      'stun:stun.cloudflare.com:3478',
      'stun:stun.l.google.com:19302',
    ],
  },
]

export function splitIntoFrames(payload, msgId, extraFlags = 0) {
  const isStr = typeof payload === 'string'
  const flags = (isStr ? FLAG_IS_STRING : 0) | extraFlags
  const raw = isStr ? textEncoder.encode(payload) : payload
  const total = Math.max(1, Math.ceil(raw.byteLength / MAX_CHUNK_PAYLOAD_BYTES))
  const frames = new Array(total)
  for (let i = 0; i < total; i++) {
    const slice = raw.subarray(i * MAX_CHUNK_PAYLOAD_BYTES, Math.min((i + 1) * MAX_CHUNK_PAYLOAD_BYTES, raw.byteLength))
    const frame = new Uint8Array(HEADER_BYTES + slice.byteLength)
    const view = new DataView(frame.buffer)
    view.setUint16(0, HEADER_MAGIC, false)
    view.setUint8(2, HEADER_VERSION)
    view.setUint8(3, flags)
    view.setUint32(4, msgId >>> 0, false)
    view.setUint32(8, i >>> 0, false)
    view.setUint32(12, total >>> 0, false)
    frame.set(slice, HEADER_BYTES)
    frames[i] = frame
  }
  return frames
}

export class ChunkReassembler {
  constructor() {
    this.inflight = new Map()
  }

  /** @returns {{msgId:number, flags:number, isString:boolean, payloadBytes:Uint8Array} | null} */
  push(raw) {
    const buf = raw instanceof Uint8Array ? raw : new Uint8Array(raw)
    if (buf.byteLength < HEADER_BYTES) throw new Error(`frame shorter than header (${buf.byteLength}B)`)
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
    if (view.getUint16(0, false) !== HEADER_MAGIC || view.getUint8(2) !== HEADER_VERSION) {
      throw new Error('invalid frame magic/version')
    }
    const flags = view.getUint8(3)
    const msgId = view.getUint32(4, false)
    const idx = view.getUint32(8, false)
    const total = view.getUint32(12, false)
    const body = buf.subarray(HEADER_BYTES)
    if (flags & FLAG_IS_ABORTED) {
      this.inflight.delete(msgId)
      return null
    }
    if (total === 1 && idx === 0) {
      return { msgId, flags, isString: (flags & FLAG_IS_STRING) !== 0, payloadBytes: body }
    }
    let st = this.inflight.get(msgId)
    if (!st) {
      st = { flags, total, parts: new Array(total), received: 0, byteLength: 0 }
      this.inflight.set(msgId, st)
    }
    if (idx >= st.total) {
      this.inflight.delete(msgId)
      throw new Error(`chunk index out of range ${idx}/${st.total}`)
    }
    if (!st.parts[idx]) {
      st.parts[idx] = body
      st.received++
      st.byteLength += body.byteLength
    }
    if (st.received < st.total) return null
    this.inflight.delete(msgId)
    const merged = new Uint8Array(st.byteLength)
    let off = 0
    for (const p of st.parts) {
      merged.set(p, off)
      off += p.byteLength
    }
    return { msgId, flags: st.flags, isString: (st.flags & FLAG_IS_STRING) !== 0, payloadBytes: merged }
  }
}

async function sendFramesWithBackpressure(dc, frames) {
  dc.bufferedAmountLowThreshold = LOW_WATER_MARK_BYTES
  for (const frame of frames) {
    if (dc.readyState !== 'open') throw new Error('RTCDataChannel closed')
    if (dc.bufferedAmount + frame.byteLength > HIGH_WATER_MARK_BYTES) {
      await new Promise((resolve, reject) => {
        const cleanup = () => {
          dc.removeEventListener('bufferedamountlow', onLow)
          dc.removeEventListener('close', onClose)
        }
        const onLow = () => (cleanup(), resolve())
        const onClose = () => (cleanup(), reject(new Error('RTCDataChannel closed during backpressure wait')))
        dc.addEventListener('bufferedamountlow', onLow)
        dc.addEventListener('close', onClose)
      })
    }
    dc.send(frame)
  }
}

async function decodeFrameText(flags, bytes) {
  if ((flags & FLAG_IS_DEFLATE) === 0) return textDecoder.decode(bytes)
  // Host compresses JSON >= 1 KiB with zlib deflate (Node deflateSync) == DecompressionStream('deflate').
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate'))
  return textDecoder.decode(await new Response(stream).arrayBuffer())
}

function bytesToBase64(bytes) {
  let bin = ''
  for (let i = 0; i < bytes.byteLength; i += 0x8000) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000))
  }
  return btoa(bin)
}

function base64ToBytes(b64) {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function extractSdpFingerprint(sdp) {
  const m = /a=fingerprint:sha-256\s+([0-9A-Fa-f:]+)/i.exec(sdp || '')
  return m ? m[1].toUpperCase() : ''
}

async function hmacSha256Hex(key, message) {
  const k = await crypto.subtle.importKey('raw', textEncoder.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', k, textEncoder.encode(message)))
  return Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join('')
}

function randomId() {
  if (crypto.randomUUID) return crypto.randomUUID()
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('')
}

function abortError(signal) {
  return signal?.reason ?? new DOMException('Aborted', 'AbortError')
}

function withAbort(promise, signal) {
  if (!signal) return promise
  if (signal.aborted) return Promise.reject(abortError(signal))
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(abortError(signal))
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      (v) => (signal.removeEventListener('abort', onAbort), resolve(v)),
      (e) => (signal.removeEventListener('abort', onAbort), reject(e)),
    )
  })
}

function deferred() {
  let resolve, reject
  const promise = new Promise((res, rej) => ((resolve = res), (reject = rej)))
  promise.catch(() => {})
  return { promise, resolve, reject }
}

// ---- configuration ----------------------------------------------------------------------------

/**
 * Resolve deployment config. Priority: explicit options > window.__BIFROST_CONFIG__ (config.js)
 * > gateway-injected window.__BIFROST_ROOM__ > ?room= query.
 * SECURITY: signalUrl is never read from the URL, otherwise a crafted link could exfiltrate the token.
 */
export function resolveConfig(options = {}) {
  const g = globalThis
  const file = g.__BIFROST_CONFIG__ && typeof g.__BIFROST_CONFIG__ === 'object' ? g.__BIFROST_CONFIG__ : {}
  const cfg = { ...file, ...options }
  const loc = g.location
  const injectedRoom = String(g.__BIFROST_ROOM__ || g.__STARBASE_ROOM__ || '').trim()
  const queryRoom = loc ? (new URLSearchParams(loc.search).get('room') || '').trim() : ''
  const room = String(cfg.room || injectedRoom || queryRoom || '').trim()

  let mode = cfg.mode
  if (mode !== 'direct' && mode !== 'bifrost') mode = room ? 'bifrost' : 'direct'

  let signalUrl = cfg.signalUrl || ''
  if (signalUrl) {
    const u = new URL(signalUrl, loc ? loc.href : 'http://localhost/')
    if (u.protocol === 'http:') u.protocol = 'ws:'
    else if (u.protocol === 'https:') u.protocol = 'wss:'
    signalUrl = u.toString()
  } else if (loc) {
    signalUrl = `${loc.protocol === 'https:' ? 'wss:' : 'ws:'}//${loc.host}/_signal`
  }

  return {
    mode,
    room,
    signalUrl,
    apiBase: String(cfg.apiBase || '').replace(/\/+$/, ''),
    iceServers: cfg.iceServers || DEFAULT_ICE_SERVERS,
    p2p: cfg.p2p !== false,
    promptToken: cfg.promptToken !== false,
    connectTimeoutMs: Number(cfg.connectTimeoutMs) > 0 ? Number(cfg.connectTimeoutMs) : 15000,
    requestTimeoutMs: Number(cfg.requestTimeoutMs) > 0 ? Number(cfg.requestTimeoutMs) : 60000,
    eager: cfg.eager !== false,
    tokenStorageKey: cfg.tokenStorageKey || ((r) => `bifrost_token:${r.toLowerCase()}`),
  }
}

// ---- token handling (#token=... never leaves the browser except to the Host) -------------------

function readStored(key) {
  try {
    return sessionStorage.getItem(key) || localStorage.getItem(key) || ''
  } catch {
    return ''
  }
}

function writeStored(key, value) {
  try {
    if (value) {
      sessionStorage.setItem(key, value)
      localStorage.setItem(key, value)
    } else {
      sessionStorage.removeItem(key)
      localStorage.removeItem(key)
    }
  } catch {}
}

function takeHashToken() {
  const loc = globalThis.location
  if (!loc || !loc.hash) return ''
  const params = new URLSearchParams(loc.hash.slice(1))
  const token = params.get('token') || ''
  if (token) {
    params.delete('token')
    const rest = params.toString()
    globalThis.history?.replaceState(null, '', `${loc.pathname}${loc.search}${rest ? '#' + rest : ''}`)
  }
  return token
}

// ---- transports -------------------------------------------------------------------------------

function createStatusHub(initial) {
  const listeners = new Set()
  const hub = {
    current: initial,
    emit(state, detail = {}) {
      hub.current = { state, ...detail }
      for (const fn of listeners) {
        try {
          fn(hub.current)
        } catch (e) {
          console.error('[bifrost] status listener failed', e)
        }
      }
    },
    on(fn) {
      listeners.add(fn)
      fn(hub.current)
      return () => listeners.delete(fn)
    },
  }
  return hub
}

function createDirectTransport(cfg) {
  const status = createStatusHub({ state: 'direct' })
  return {
    mode: 'direct',
    room: '',
    get status() {
      return status.current
    },
    onStatus: (fn) => status.on(fn),
    ready: () => Promise.resolve(),
    fetch: (input, init) => {
      if (typeof input === 'string') return globalThis.fetch(cfg.apiBase + input, init)
      if (input instanceof URL && cfg.apiBase && input.origin === globalThis.location?.origin) {
        return globalThis.fetch(cfg.apiBase + input.pathname + input.search, init)
      }
      return globalThis.fetch(input, init)
    },
    setToken() {},
    close() {},
  }
}

function createBifrostTransport(cfg) {
  const status = createStatusHub({ state: 'connecting' })
  const storageKey = cfg.tokenStorageKey(cfg.room)
  let token = takeHashToken()
  if (token) writeStored(storageKey, token)
  else token = readStored(storageKey)

  let canonicalRoom = cfg.room
  let ws = null
  let pc = null
  let dcRpc = null
  let relayReady = false
  let p2pReady = false
  let authFailed = false
  let closed = false
  let reconnecting = false
  let reconnectTimer = null
  let readyPromise = null
  let seq = 1
  let frameMsgId = 1
  const pending = new Map() // id -> { resolve, reject, timer }

  const signalUrl = (() => {
    const u = new URL(cfg.signalUrl)
    u.searchParams.set('role', 'client')
    u.searchParams.set('room', cfg.room)
    return u.toString()
  })()

  function sendSignal(obj) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj))
      return true
    }
    return false
  }

  function settle(res) {
    const p = res && pending.get(res.id)
    if (!p) return
    pending.delete(res.id)
    clearTimeout(p.timer)
    p.resolve(res)
  }

  function teardown(err) {
    relayReady = false
    p2pReady = false
    if (ws) {
      ws.onopen = ws.onmessage = ws.onerror = ws.onclose = null
      try {
        ws.close()
      } catch {}
      ws = null
    }
    if (pc) {
      pc.onicecandidate = pc.onconnectionstatechange = null
      try {
        pc.close()
      } catch {}
      pc = null
      dcRpc = null
    }
    if (err) {
      for (const [id, p] of pending) {
        clearTimeout(p.timer)
        p.reject(err)
        pending.delete(id)
      }
    }
  }

  function markAuthFailed(message) {
    authFailed = true
    token = ''
    writeStored(storageKey, '')
    const err = Object.assign(new Error(message || 'Host rejected token'), { code: 'AUTH_FAILED' })
    teardown(err)
    status.emit('auth-failed', { message: err.message })
    return err
  }

  function closeP2P() {
    p2pReady = false
    if (pc) {
      pc.onicecandidate = pc.onconnectionstatechange = null
      try {
        pc.close()
      } catch {}
      pc = null
      dcRpc = null
    }
    if (relayReady) status.emit('relay')
  }

  function startP2P(done) {
    if (!cfg.p2p || typeof RTCPeerConnection === 'undefined') return
    const peer = new RTCPeerConnection({ iceServers: cfg.iceServers })
    pc = peer
    // Must match the Host exactly: negotiated ids 0/1/2, ordered.
    const rpc = peer.createDataChannel('dsh-rpc', { negotiated: true, id: 0, ordered: true })
    const mux = peer.createDataChannel('dsh-mux', { negotiated: true, id: 1, ordered: true })
    const blob = peer.createDataChannel('dsh-blob', { negotiated: true, id: 2, ordered: true })
    for (const dc of [rpc, mux, blob]) dc.binaryType = 'arraybuffer'
    dcRpc = rpc
    const assembler = new ChunkReassembler()
    let remoteSet = false
    const queuedIce = []

    rpc.onmessage = async (ev) => {
      if (pc !== peer) return
      try {
        const msg = assembler.push(ev.data)
        if (!msg || !msg.isString) return
        const env = JSON.parse(await decodeFrameText(msg.flags, msg.payloadBytes))
        if (env.t === 'auth_ok') {
          p2pReady = true
          status.emit('p2p')
          done()
        } else if (env.t === 'auth_err') {
          done(markAuthFailed(env.message))
        } else if (env.t === 'http:res') {
          settle(env)
        }
      } catch (e) {
        console.error('[bifrost] DataChannel message error', e)
      }
    }
    rpc.onopen = () => {
      sendFramesWithBackpressure(rpc, splitIntoFrames(JSON.stringify({ t: 'auth', token, interactions: 'answer' }), frameMsgId++)).catch(
        (e) => console.warn('[bifrost] DataChannel auth send failed, staying on relay', e),
      )
    }
    rpc.onclose = () => {
      if (pc === peer) {
        closeP2P()
        if (!relayReady) scheduleReconnect('DataChannel closed')
      }
    }
    peer.onicecandidate = (ev) => {
      if (ev.candidate) sendSignal({ type: 'webrtc:ice', payload: { candidate: ev.candidate.toJSON() } })
    }
    peer.onconnectionstatechange = () => {
      if (pc === peer && peer.connectionState === 'failed') {
        closeP2P()
        if (!relayReady) scheduleReconnect('PeerConnection failed')
      }
    }

    // Exposed so the signaling handler can feed answer / ICE into this peer.
    peer.__bifrost = {
      async answer(sdp) {
        await peer.setRemoteDescription({ type: 'answer', sdp })
        remoteSet = true
        while (queuedIce.length) await peer.addIceCandidate(queuedIce.shift())
      },
      async ice(candidate) {
        if (remoteSet) await peer.addIceCandidate(candidate)
        else queuedIce.push(candidate)
      },
    }
    ;(async () => {
      const offer = await peer.createOffer()
      await peer.setLocalDescription(offer)
      const fingerprint = extractSdpFingerprint(offer.sdp)
      const timestamp = Date.now()
      const nonce = randomId()
      const sig = await hmacSha256Hex(token, `${canonicalRoom}:${fingerprint}:${timestamp}:${nonce}`)
      sendSignal({ type: 'webrtc:offer', payload: { sdp: offer.sdp, timestamp, nonce, sig } })
    })().catch((e) => console.warn('[bifrost] WebRTC offer failed, staying on relay', e))
  }

  function connect() {
    return new Promise((resolve, reject) => {
      if (!token) {
        const t = cfg.promptToken && typeof globalThis.prompt === 'function' ? globalThis.prompt(`Access token for room [${cfg.room}]:`) : ''
        if (t && t.trim()) {
          token = t.trim()
          writeStored(storageKey, token)
        } else {
          status.emit('need-token')
          reject(Object.assign(new Error('Missing room token'), { code: 'NEED_TOKEN' }))
          return
        }
      }
      status.emit(reconnecting ? 'reconnecting' : 'connecting')
      let settled = false
      const done = (err) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        if (err) {
          teardown()
          reject(err)
        } else resolve()
      }
      const timer = setTimeout(() => done(new Error(`Host of room [${cfg.room}] did not respond in time`)), cfg.connectTimeoutMs)

      const sock = new WebSocket(signalUrl)
      ws = sock
      sock.onclose = () => {
        if (ws !== sock) return
        ws = null
        relayReady = false
        if (!settled) done(new Error('Signaling WebSocket closed'))
        else if (!p2pReady) scheduleReconnect('Signaling WebSocket closed')
        else status.emit('p2p', { signaling: 'closed' })
      }
      sock.onmessage = async (ev) => {
        if (ws !== sock) return
        let env
        try {
          env = JSON.parse(String(ev.data))
        } catch {
          return
        }
        try {
          switch (env.type) {
            case 'welcome':
              if (env.roomId) canonicalRoom = String(env.roomId)
              sendSignal({ type: 'relay:auth', payload: { token, interactions: 'answer' } })
              startP2P(done)
              break
            case 'relay:auth_ok':
              relayReady = true
              if (!p2pReady) status.emit('relay')
              done()
              break
            case 'relay:auth_err':
              done(markAuthFailed(env.payload?.message))
              break
            case 'relay:rpc:res':
            case 'relay:http:res':
              if (env.payload?.t === 'http:res') settle(env.payload)
              break
            case 'webrtc:answer':
              if (env.payload?.sdp && pc?.__bifrost) await pc.__bifrost.answer(env.payload.sdp)
              break
            case 'webrtc:ice':
              if (env.payload?.candidate && pc?.__bifrost) await pc.__bifrost.ice(env.payload.candidate)
              break
            case 'webrtc:reject':
              if (env.payload?.code === 'INVALID_TOKEN') done(markAuthFailed(env.payload.message))
              else closeP2P() // e.g. Host without WebRTC support: keep using relay
              break
            case 'host_disconnected':
              if (!settled) done(new Error('Host disconnected'))
              else scheduleReconnect('Host disconnected')
              break
            case 'error': {
              const err = Object.assign(new Error(env.message || env.code || 'Gateway error'), { code: env.code })
              if (!settled) done(err)
              else scheduleReconnect(err.message)
              break
            }
          }
        } catch (e) {
          console.warn('[bifrost] signaling message error', e)
        }
      }
    })
  }

  function scheduleReconnect(reason) {
    if (closed || authFailed || reconnecting) return
    reconnecting = true
    teardown(Object.assign(new Error(`Connection lost: ${reason}`), { code: 'CONNECTION_LOST' }))
    const d = deferred()
    readyPromise = d.promise
    let attempt = 0
    const tryOnce = async () => {
      reconnectTimer = null
      if (closed || authFailed) {
        reconnecting = false
        d.reject(new Error('Transport closed'))
        return
      }
      attempt++
      try {
        await connect()
        reconnecting = false
        d.resolve()
      } catch (e) {
        if (authFailed || e.code === 'NEED_TOKEN') {
          reconnecting = false
          readyPromise = null
          d.reject(e)
          return
        }
        const delayMs = Math.min(30000, 1000 * 2 ** Math.min(attempt, 5))
        status.emit('reconnecting', { attempt, delayMs, reason: e.message })
        reconnectTimer = setTimeout(tryOnce, delayMs)
      }
    }
    status.emit('reconnecting', { attempt: 0, delayMs: 1000, reason })
    reconnectTimer = setTimeout(tryOnce, 1000)
  }

  function ensureReady(signal) {
    if (closed) return Promise.reject(new Error('Transport closed'))
    if (authFailed) return Promise.reject(Object.assign(new Error('Host rejected token'), { code: 'AUTH_FAILED' }))
    if (!readyPromise) {
      const p = connect().catch((err) => {
        if (readyPromise === p) readyPromise = null
        if (!authFailed && err.code !== 'NEED_TOKEN') scheduleReconnect(err.message)
        throw err
      })
      readyPromise = p
    }
    return withAbort(readyPromise, signal)
  }

  async function sendRequest(msg, signal) {
    const res = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (pending.delete(msg.id)) reject(new Error(`Request ${msg.path} timed out`))
      }, cfg.requestTimeoutMs)
      pending.set(msg.id, { resolve, reject, timer })
      signal?.addEventListener('abort', () => {
        const p = pending.get(msg.id)
        if (p) {
          pending.delete(msg.id)
          clearTimeout(p.timer)
          reject(abortError(signal))
        }
      }, { once: true })
    })
    try {
      if (p2pReady && dcRpc?.readyState === 'open') {
        await sendFramesWithBackpressure(dcRpc, splitIntoFrames(JSON.stringify(msg), frameMsgId++))
      } else if (!sendSignal({ type: 'relay:http:req', payload: msg })) {
        throw Object.assign(new Error('Transport not ready'), { code: 'CONNECTION_LOST' })
      }
    } catch (e) {
      const p = pending.get(msg.id)
      if (p) {
        pending.delete(msg.id)
        clearTimeout(p.timer)
      }
      throw e
    }
    return res
  }

  async function tunnelFetch(input, init = {}) {
    // Normalise everything (Request/URL/string, FormData/Blob/URLSearchParams bodies, Headers) via Request.
    const req =
      input instanceof Request
        ? new Request(input, init)
        : new Request(new URL(String(input), 'http://bifrost.invalid/'), init)
    const url = new URL(req.url)
    const headers = {}
    req.headers.forEach((v, k) => (headers[k] = v))
    let bodyBase64 = ''
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const bytes = new Uint8Array(await req.arrayBuffer())
      if (bytes.byteLength) bodyBase64 = bytesToBase64(bytes)
    }
    await ensureReady(init.signal)
    const msg = { t: 'http:req', id: `h_${seq++}`, path: url.pathname + url.search, method: req.method, headers, bodyBase64 }
    const res = await sendRequest(msg, init.signal)
    const resHeaders = new Headers(res.headers || {})
    resHeaders.delete('content-encoding')
    resHeaders.delete('content-length')
    const st = Number(res.status) >= 200 && Number(res.status) <= 599 ? Number(res.status) : 502
    const nullBody = req.method === 'HEAD' || [204, 205, 304].includes(st)
    const body = nullBody ? null : res.bodyBase64 ? base64ToBytes(res.bodyBase64) : res.body ?? ''
    return new Response(body, { status: st, headers: resHeaders })
  }

  const transport = {
    mode: 'bifrost',
    room: cfg.room,
    get status() {
      return status.current
    },
    onStatus: (fn) => status.on(fn),
    ready: (signal) => ensureReady(signal),
    fetch: tunnelFetch,
    /** Provide/replace the room token (e.g. from a login form) and reconnect. */
    setToken(next) {
      token = String(next || '').trim()
      writeStored(storageKey, token)
      authFailed = false
      if (reconnectTimer) clearTimeout(reconnectTimer)
      reconnectTimer = null
      reconnecting = false
      readyPromise = null
      teardown(Object.assign(new Error('Token changed'), { code: 'CONNECTION_LOST' }))
      return ensureReady()
    },
    close() {
      closed = true
      if (reconnectTimer) clearTimeout(reconnectTimer)
      teardown(new Error('Transport closed'))
      status.emit('closed')
    },
  }

  if (cfg.eager) ensureReady().catch(() => {})
  return transport
}

/** Create the transport for the current deployment (auto-detected, see resolveConfig). */
export function createTransport(options = {}) {
  const cfg = resolveConfig(options)
  return cfg.mode === 'bifrost' && cfg.room ? createBifrostTransport(cfg) : createDirectTransport(cfg)
}
