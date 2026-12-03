// p2p-sdk.js — Browser-native ES Module SDK for p2p-web (Zero external dependencies)

export const PROTOCOL_VERSION = 0x01;
export const HEADER_SIZE = 16;
export const MAX_FRAME_SIZE = 16 * 1024; // 16384 bytes
export const MAX_CHUNK_PAYLOAD_SIZE = MAX_FRAME_SIZE - HEADER_SIZE; // 16368 bytes

export const LOW_WATER_MARK = 64 * 1024; // 64 KiB
export const HIGH_WATER_MARK = 256 * 1024; // 256 KiB

export const DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024; // 4 MiB
export const DEFAULT_MAX_IN_FLIGHT = 32;
export const DEFAULT_REASSEMBLY_TTL_MS = 30 * 1000; // 30s idle fragment timeout

export const FrameType = Object.freeze({
  REQ: 0x01,
  RESP: 0x02,
  PUSH: 0x03,
  ERR: 0x04,
  PING: 0x05,
  PONG: 0x06,
});

export const FrameFlags = Object.freeze({
  MORE_FRAGMENTS: 0x01,
  IS_BINARY: 0x02,
});

const KNOWN_FLAGS_MASK = FrameFlags.MORE_FRAGMENTS | FrameFlags.IS_BINARY;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class P2PError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'P2PError';
    this.code = code;
  }
}

function isValidFrameType(t) {
  return t >= FrameType.REQ && t <= FrameType.PONG;
}

export function toUint8Array(input) {
  if (input == null) {
    return new Uint8Array(0);
  }
  if (input instanceof Uint8Array) {
    return input;
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new P2PError('ERR_INVALID_ARGUMENT', 'Expected Uint8Array, ArrayBuffer, or ArrayBufferView');
}

export function splitFrames(frameType, isBinary, requestId, payloadBytes, maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES) {
  if (!isValidFrameType(frameType)) {
    throw new P2PError('ERR_INVALID_FRAME', `Unknown frame type: 0x${frameType.toString(16)}`);
  }
  if (frameType === FrameType.PUSH && requestId !== 0) {
    throw new P2PError('ERR_INVALID_FRAME', 'PUSH frame must use RequestID 0');
  }
  const bytes = toUint8Array(payloadBytes);
  const total = bytes.byteLength;
  if (total > maxMessageBytes) {
    throw new P2PError('ERR_MESSAGE_TOO_LARGE', `Payload length ${total} exceeds max ${maxMessageBytes}`);
  }

  const baseFlags = isBinary ? FrameFlags.IS_BINARY : 0;

  if (total === 0) {
    const buf = new ArrayBuffer(HEADER_SIZE);
    const view = new DataView(buf);
    view.setUint8(0, PROTOCOL_VERSION);
    view.setUint8(1, frameType);
    view.setUint8(2, baseFlags);
    view.setUint8(3, 0);
    view.setUint32(4, requestId >>> 0, false);
    view.setUint32(8, 0, false);
    view.setUint32(12, 0, false);
    return [new Uint8Array(buf)];
  }

  const frames = [];
  for (let offset = 0; offset < total; offset += MAX_CHUNK_PAYLOAD_SIZE) {
    const end = Math.min(offset + MAX_CHUNK_PAYLOAD_SIZE, total);
    const flags = baseFlags | (end < total ? FrameFlags.MORE_FRAGMENTS : 0);
    const chunkLen = end - offset;

    const frame = new Uint8Array(HEADER_SIZE + chunkLen);
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    view.setUint8(0, PROTOCOL_VERSION);
    view.setUint8(1, frameType);
    view.setUint8(2, flags);
    view.setUint8(3, 0);
    view.setUint32(4, requestId >>> 0, false);
    view.setUint32(8, total >>> 0, false);
    view.setUint32(12, offset >>> 0, false);
    frame.set(bytes.subarray(offset, end), HEADER_SIZE);
    frames.push(frame);
  }
  return frames;
}

export function parseFrame(rawInput) {
  let raw;
  try {
    raw = toUint8Array(rawInput);
  } catch {
    throw new P2PError('ERR_INVALID_FRAME', 'Frame must be binary buffer');
  }

  if (raw.byteLength < HEADER_SIZE || raw.byteLength > MAX_FRAME_SIZE) {
    throw new P2PError('ERR_INVALID_FRAME', 'Frame size out of bounds [16, 16384]');
  }

  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const version = view.getUint8(0);
  const type = view.getUint8(1);
  const flags = view.getUint8(2);
  const reserved = view.getUint8(3);
  const requestId = view.getUint32(4, false);
  const totalLength = view.getUint32(8, false);
  const chunkOffset = view.getUint32(12, false);

  if (version !== PROTOCOL_VERSION) {
    throw new P2PError('ERR_UNSUPPORTED_VERSION', `Unsupported version: 0x${version.toString(16)}`);
  }
  if (!isValidFrameType(type)) {
    throw new P2PError('ERR_INVALID_FRAME', `Unknown frame type: 0x${type.toString(16)}`);
  }
  if ((flags & ~KNOWN_FLAGS_MASK) !== 0) {
    throw new P2PError('ERR_INVALID_FRAME', `Unknown frame flags: 0x${flags.toString(16)}`);
  }
  if (reserved !== 0) {
    throw new P2PError('ERR_INVALID_FRAME', `Non-zero reserved byte: 0x${reserved.toString(16)}`);
  }
  if (type === FrameType.PUSH && requestId !== 0) {
    throw new P2PError('ERR_INVALID_FRAME', 'PUSH frame must have RequestID 0');
  }

  return {
    type,
    moreFragments: (flags & FrameFlags.MORE_FRAGMENTS) !== 0,
    isBinary: (flags & FrameFlags.IS_BINARY) !== 0,
    requestId,
    totalLength,
    chunkOffset,
    chunk: raw.subarray(HEADER_SIZE),
  };
}

export class FrameReassembler {
  constructor(
    maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES,
    maxInFlight = DEFAULT_MAX_IN_FLIGHT,
    ttlMs = DEFAULT_REASSEMBLY_TTL_MS
  ) {
    this.maxMessageBytes = maxMessageBytes;
    this.maxInFlight = maxInFlight;
    this.ttlMs = ttlMs;
    this.inflight = new Map();
  }

  _pruneExpired(now) {
    for (const [k, v] of this.inflight) {
      if (now > v.expiresAt) {
        this.inflight.delete(k);
      }
    }
  }

  push(rawInput, now = Date.now()) {
    const f = parseFrame(rawInput);
    if (f.totalLength > this.maxMessageBytes) {
      throw new P2PError('ERR_MESSAGE_TOO_LARGE', `Declared totalLength ${f.totalLength} exceeds cap`);
    }

    const chunkLen = f.chunk.byteLength;
    if (chunkLen > f.totalLength || f.chunkOffset > f.totalLength - chunkLen) {
      throw new P2PError('ERR_FRAGMENT_MISMATCH', 'Fragment bounds exceed totalLength');
    }

    const key = `${f.type}:${f.requestId}`;
    let existing = this.inflight.get(key);
    if (existing && now > existing.expiresAt) {
      this.inflight.delete(key);
      existing = undefined;
    }

    if (!existing && !f.moreFragments) {
      if (f.chunkOffset !== 0 || chunkLen !== f.totalLength) {
        throw new P2PError('ERR_FRAGMENT_MISMATCH', 'Invalid single-frame offset or length');
      }
      const copy = new Uint8Array(chunkLen);
      copy.set(f.chunk);
      return {
        type: f.type,
        isBinary: f.isBinary,
        requestId: f.requestId,
        payload: copy,
      };
    }

    if (!existing) {
      if (f.chunkOffset !== 0 || chunkLen === 0 || chunkLen >= f.totalLength) {
        throw new P2PError('ERR_FRAGMENT_MISMATCH', 'Invalid initial fragment');
      }
      this._pruneExpired(now);
      if (this.inflight.size >= this.maxInFlight) {
        throw new P2PError('ERR_TOO_MANY_IN_FLIGHT', 'Too many concurrent fragmented messages');
      }
      const copy = new Uint8Array(chunkLen);
      copy.set(f.chunk);
      this.inflight.set(key, {
        totalLength: f.totalLength,
        isBinary: f.isBinary,
        receivedLength: chunkLen,
        chunks: [copy],
        expiresAt: now + this.ttlMs,
      });
      return null;
    }

    if (f.totalLength !== existing.totalLength || f.isBinary !== existing.isBinary) {
      this.inflight.delete(key);
      throw new P2PError('ERR_FRAGMENT_MISMATCH', 'Inconsistent fragment metadata');
    }
    if (f.chunkOffset !== existing.receivedLength) {
      this.inflight.delete(key);
      throw new P2PError('ERR_FRAGMENT_MISMATCH', `Expected offset ${existing.receivedLength}, got ${f.chunkOffset}`);
    }
    if (f.moreFragments && chunkLen === 0) {
      this.inflight.delete(key);
      throw new P2PError('ERR_FRAGMENT_MISMATCH', 'Empty intermediate fragment');
    }

    const copy = new Uint8Array(chunkLen);
    copy.set(f.chunk);
    existing.chunks.push(copy);
    existing.receivedLength += chunkLen;
    existing.expiresAt = now + this.ttlMs;

    if (f.moreFragments) {
      if (existing.receivedLength >= existing.totalLength) {
        this.inflight.delete(key);
        throw new P2PError('ERR_FRAGMENT_MISMATCH', 'MORE_FRAGMENTS set at end of message');
      }
      return null;
    }

    this.inflight.delete(key);
    if (existing.receivedLength !== existing.totalLength) {
      throw new P2PError('ERR_FRAGMENT_MISMATCH', 'Final reassembled length mismatch');
    }

    const merged = new Uint8Array(existing.totalLength);
    let pos = 0;
    for (const c of existing.chunks) {
      merged.set(c, pos);
      pos += c.byteLength;
    }
    return {
      type: f.type,
      isBinary: existing.isBinary,
      requestId: f.requestId,
      payload: merged,
    };
  }
}

export async function sendFrameWithBackpressure(dc, frame, highWater = HIGH_WATER_MARK, signal = null) {
  const bytes = toUint8Array(frame);
  if (bytes.byteLength > MAX_FRAME_SIZE) {
    throw new P2PError('ERR_FRAME_TOO_LARGE', `Frame size ${bytes.byteLength} exceeds 16 KiB limit`);
  }
  if (signal?.aborted || !dc || dc.readyState !== 'open') {
    throw new P2PError('ERR_CHANNEL_CLOSED', 'DataChannel is not open');
  }

  dc.send(bytes);

  while (dc.bufferedAmount >= highWater) {
    if (signal?.aborted || dc.readyState !== 'open') {
      throw new P2PError('ERR_CHANNEL_CLOSED', 'DataChannel closed while waiting for backpressure');
    }
    await new Promise((resolve, reject) => {
      let prevLow = null;
      const useDOMEvents = typeof dc.addEventListener === 'function';

      const cleanup = () => {
        if (useDOMEvents) {
          dc.removeEventListener('bufferedamountlow', onLow);
          dc.removeEventListener('close', onClose);
          dc.removeEventListener('error', onClose);
        } else if (dc.onbufferedamountlow === onLowFallback) {
          dc.onbufferedamountlow = prevLow;
        }
        signal?.removeEventListener('abort', onClose);
      };

      const onLow = () => {
        cleanup();
        resolve();
      };
      const onLowFallback = (ev) => {
        cleanup();
        prevLow?.(ev);
        resolve();
      };
      const onClose = () => {
        cleanup();
        reject(new P2PError('ERR_CHANNEL_CLOSED', 'DataChannel closed during backpressure wait'));
      };

      if (useDOMEvents) {
        dc.addEventListener('bufferedamountlow', onLow);
        dc.addEventListener('close', onClose);
        dc.addEventListener('error', onClose);
      } else {
        prevLow = dc.onbufferedamountlow;
        dc.onbufferedamountlow = onLowFallback;
      }
      signal?.addEventListener('abort', onClose, { once: true });

      if (signal?.aborted || dc.readyState !== 'open') {
        onClose();
      } else if (dc.bufferedAmount < highWater) {
        onLow();
      }
    });
  }
}

function sanitizeSTUNServers(iceServers) {
  if (!Array.isArray(iceServers)) return [];
  const out = [];
  for (const entry of iceServers) {
    if (!entry || !entry.urls) continue;
    const rawList = Array.isArray(entry.urls) ? entry.urls : [entry.urls];
    const stunOnly = [];
    for (const u of rawList) {
      if (typeof u !== 'string') continue;
      const trimmed = u.trim();
      const lower = trimmed.toLowerCase();
      if (lower.startsWith('stun:') || lower.startsWith('stuns:')) {
        stunOnly.push(trimmed);
      }
    }
    if (stunOnly.length > 0) {
      out.push({ urls: stunOnly });
    }
  }
  return out;
}

export class P2PClient {
  constructor(options = {}) {
    this.signalPath = options.signalPath || '/_p2p/signal';
    this.signalUrl = options.signalUrl || null;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 15000;
    this.rpcTimeoutMs = options.rpcTimeoutMs ?? 30000;
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
    this.WebSocketImpl = options.WebSocketImpl || globalThis.WebSocket;
    this.RTCPeerConnectionImpl = options.RTCPeerConnectionImpl || globalThis.RTCPeerConnection;

    this.state = 'disconnected';
    this.clientId = null;
    this.roomId = null;

    this._listeners = new Map();
    this._pushHandlers = new Map();
    this._pendingCalls = new Map();
    this._pendingPings = new Map();
    this._nextRequestId = 1;

    this._frameWriteChain = Promise.resolve();
    this._pushChain = Promise.resolve();

    this._connSeq = 0;
    this._cancelPendingConnect = null;
    this._connectPromise = null;
    this._transportAbort = null;

    this._ws = null;
    this._pc = null;
    this._rpcDC = null;
    this._reassembler = new FrameReassembler(this.maxMessageBytes);
  }

  on(event, handler) {
    if (!this._listeners.has(event)) {
      this._listeners.set(event, new Set());
    }
    this._listeners.get(event).add(handler);
    return () => this.off(event, handler);
  }

  off(event, handler) {
    this._listeners.get(event)?.delete(handler);
  }

  onPush(event, handler) {
    if (!this._pushHandlers.has(event)) {
      this._pushHandlers.set(event, new Set());
    }
    this._pushHandlers.get(event).add(handler);
    return () => this._pushHandlers.get(event)?.delete(handler);
  }

  _setState(nextState) {
    if (this.state === nextState) return;
    this.state = nextState;
    const set = this._listeners.get('statechange');
    if (set) {
      for (const fn of set) {
        try {
          fn(nextState);
        } catch {
          // Ignore user listener exceptions.
        }
      }
    }
  }

  _resolveSignalUrl() {
    if (this.signalUrl) return this.signalUrl;
    if (typeof globalThis.location !== 'undefined' && globalThis.location.host) {
      const proto = globalThis.location.protocol === 'https:' ? 'wss:' : 'ws:';
      return `${proto}//${globalThis.location.host}${this.signalPath}`;
    }
    throw new P2PError('ERR_INVALID_CONFIG', 'signalUrl is required outside browser context');
  }

  async connect() {
    if (this.state === 'connected') return;
    if (this._connectPromise) return this._connectPromise;

    const seq = ++this._connSeq;
    const p = this._doConnect(seq).finally(() => {
      if (this._connectPromise === p) {
        this._connectPromise = null;
      }
    });
    this._connectPromise = p;
    return p;
  }

  async _doConnect(seq) {
    if (typeof this.WebSocketImpl !== 'function') {
      throw new P2PError('ERR_UNSUPPORTED_ENV', 'WebSocket is not available');
    }
    if (typeof this.RTCPeerConnectionImpl !== 'function') {
      throw new P2PError('ERR_UNSUPPORTED_ENV', 'RTCPeerConnection is not available');
    }

    this._reassembler = new FrameReassembler(this.maxMessageBytes);
    this._frameWriteChain = Promise.resolve();
    this._pushChain = Promise.resolve();
    this._transportAbort = new AbortController();
    this._setState('connecting');

    const wsUrl = this._resolveSignalUrl();

    return new Promise((resolve, reject) => {
      let settled = false;
      let aborted = false;
      let remoteDescSet = false;
      const pendingCandidates = [];
      let signalQueue = Promise.resolve();

      const timer = setTimeout(() => {
        fail(new P2PError('ERR_CONNECT_TIMEOUT', `P2P connection timed out after ${this.connectTimeoutMs}ms`), 'failed');
      }, this.connectTimeoutMs);

      const succeed = () => {
        if (settled || seq !== this._connSeq) return;
        settled = true;
        this._cancelPendingConnect = null;
        clearTimeout(timer);
        this._setState('connected');
        // Once P2P "rpc" channel is open, close the signaling WebSocket cleanly.
        this._closeSignalingWS();
        resolve();
      };

      const fail = (err, targetState = 'failed') => {
        if (settled) return;
        settled = true;
        aborted = true;
        this._cancelPendingConnect = null;
        this._connectPromise = null;
        clearTimeout(timer);
        this._cleanupTransport(targetState, err);
        reject(err);
      };

      this._cancelPendingConnect = fail;

      const ws = new this.WebSocketImpl(wsUrl);
      this._ws = ws;

      ws.onerror = () => {
        if (!settled && this.state !== 'connected') {
          fail(new P2PError('ERR_SIGNAL_FAILED', 'Signaling WebSocket error'), 'failed');
        }
      };

      ws.onclose = () => {
        if (!settled && this.state !== 'connected') {
          fail(new P2PError('ERR_SIGNAL_CLOSED', 'Signaling WebSocket closed before P2P connected'), 'failed');
        }
      };

      const processSignalMessage = async (ev) => {
        if (aborted || seq !== this._connSeq) return;

        let msg;
        try {
          msg = JSON.parse(typeof ev.data === 'string' ? ev.data : textDecoder.decode(ev.data));
        } catch {
          return;
        }

        try {
          if (msg.type === 'error') {
            fail(new P2PError(msg.code || 'ERR_SIGNAL_ERROR', msg.message || 'Signaling error'), 'failed');
            return;
          }

          if (msg.type === 'ready') {
            if (this._pc) return;
            this.clientId = msg.client_id;
            this.roomId = msg.room_id;

            const iceServers = sanitizeSTUNServers(msg.ice_servers);
            const pc = new this.RTCPeerConnectionImpl({ iceServers });
            this._pc = pc;

            pc.onicecandidate = (iceEv) => {
              if (seq !== this._connSeq) return;
              if (iceEv.candidate && this._ws && this._ws.readyState === 1) {
                const candInit = typeof iceEv.candidate.toJSON === 'function'
                  ? iceEv.candidate.toJSON()
                  : iceEv.candidate;
                this._ws.send(JSON.stringify({
                  type: 'ice_candidate',
                  candidate: candInit,
                }));
              }
            };

            const onStateCheck = () => {
              if (seq !== this._connSeq) return;
              const iceState = pc.iceConnectionState;
              const connState = pc.connectionState;
              if (iceState === 'failed' || connState === 'failed') {
                const err = new P2PError(
                  'ERR_ICE_FAILED',
                  'Pure P2P ICE negotiation failed; symmetric NAT or UDP firewall may be blocking connection'
                );
                if (!settled) {
                  fail(err, 'failed');
                } else {
                  this._cleanupTransport('failed', err);
                }
              } else if (connState === 'closed' || iceState === 'closed') {
                const closeErr = new P2PError('ERR_DISCONNECTED', 'PeerConnection closed');
                if (!settled) {
                  fail(closeErr, 'failed');
                } else if (this.state === 'connected') {
                  this._cleanupTransport('disconnected', closeErr);
                }
              }
            };
            pc.oniceconnectionstatechange = onStateCheck;
            pc.onconnectionstatechange = onStateCheck;

            const dc = pc.createDataChannel('rpc', { ordered: true });
            dc.binaryType = 'arraybuffer';
            dc.bufferedAmountLowThreshold = LOW_WATER_MARK;
            this._rpcDC = dc;

            dc.onopen = () => {
              if (seq !== this._connSeq) return;
              dc.bufferedAmountLowThreshold = LOW_WATER_MARK;
              succeed();
            };

            dc.onmessage = (dcEv) => {
              if (seq !== this._connSeq) return;
              this._handleRPCFrame(dcEv.data);
            };

            dc.onclose = () => {
              if (seq !== this._connSeq) return;
              const closeErr = new P2PError('ERR_DISCONNECTED', 'P2P rpc DataChannel closed');
              if (!settled) {
                fail(closeErr, 'failed');
              } else if (this.state === 'connected') {
                this._cleanupTransport('disconnected', closeErr);
              }
            };

            const offer = await pc.createOffer();
            if (aborted || seq !== this._connSeq) return;
            await pc.setLocalDescription(offer);
            if (aborted || seq !== this._connSeq) return;

            if (this._ws && this._ws.readyState === 1) {
              this._ws.send(JSON.stringify({
                type: 'offer',
                sdp: offer.sdp,
              }));
            }
            return;
          }

          if (msg.type === 'answer' && this._pc) {
            await this._pc.setRemoteDescription({ type: 'answer', sdp: msg.sdp });
            if (aborted || seq !== this._connSeq || !this._pc) return;
            remoteDescSet = true;
            while (pendingCandidates.length > 0) {
              const c = pendingCandidates.shift();
              try {
                await this._pc.addIceCandidate(c);
              } catch {
                // Ignore unsupported individual candidate; ICE state machine decides connectivity.
              }
              if (aborted || seq !== this._connSeq || !this._pc) return;
            }
            return;
          }

          if (msg.type === 'ice_candidate' && this._pc) {
            const cand = msg.candidate;
            if (!cand || typeof cand.candidate !== 'string' || !cand.candidate.trim()) {
              return;
            }
            if (!remoteDescSet) {
              if (pendingCandidates.length < 64) {
                pendingCandidates.push(cand);
              }
            } else {
              try {
                await this._pc.addIceCandidate(cand);
              } catch {
                // Ignore unsupported individual candidate.
              }
            }
          }
        } catch (err) {
          fail(err instanceof P2PError ? err : new P2PError('ERR_WEBRTC_NEGOTIATION', err.message), 'failed');
        }
      };

      ws.onmessage = (ev) => {
        signalQueue = signalQueue.then(() => processSignalMessage(ev), () => processSignalMessage(ev));
      };
    });
  }

  _allocRequestId() {
    const id = this._nextRequestId >>> 0;
    this._nextRequestId = (id + 1) >>> 0;
    if (this._nextRequestId === 0) {
      this._nextRequestId = 1;
    }
    return id === 0 ? this._allocRequestId() : id;
  }

  _enqueueSingleFrame(dc, frame, signal) {
    const step = () => {
      if (signal?.aborted || dc !== this._rpcDC) {
        throw new P2PError('ERR_CHANNEL_CLOSED', 'DataChannel session closed');
      }
      return sendFrameWithBackpressure(dc, frame, HIGH_WATER_MARK, signal);
    };
    const next = this._frameWriteChain.then(step, step);
    this._frameWriteChain = next.catch(() => {});
    return next;
  }

  async _sendLogical(frameType, isBinary, requestId, payloadBytes) {
    const dc = this._rpcDC;
    const signal = this._transportAbort?.signal;
    if (!dc || dc.readyState !== 'open' || signal?.aborted) {
      throw new P2PError('ERR_CHANNEL_CLOSED', 'DataChannel is not open');
    }

    const frames = splitFrames(frameType, isBinary, requestId, payloadBytes, this.maxMessageBytes);

    const writeAllFrames = async () => {
      for (const frame of frames) {
        await this._enqueueSingleFrame(dc, frame, signal);
      }
    };

    if (frameType === FrameType.PUSH) {
      const next = this._pushChain.then(writeAllFrames, writeAllFrames);
      this._pushChain = next.catch(() => {});
      return next;
    }

    return writeAllFrames();
  }

  _handleRPCFrame(rawData) {
    let msg;
    try {
      msg = this._reassembler.push(rawData);
    } catch (err) {
      this._cleanupTransport('failed', err);
      return;
    }
    if (!msg) return;

    switch (msg.type) {
      case FrameType.PING: {
        this._sendLogical(FrameType.PONG, msg.isBinary, msg.requestId, msg.payload).catch(() => {});
        break;
      }
      case FrameType.PONG: {
        const entry = this._pendingPings.get(msg.requestId);
        if (entry) {
          this._pendingPings.delete(msg.requestId);
          clearTimeout(entry.timer);
          entry.resolve(msg.payload);
        }
        break;
      }
      case FrameType.RESP:
      case FrameType.ERR: {
        const entry = this._pendingCalls.get(msg.requestId);
        if (!entry) break;
        this._pendingCalls.delete(msg.requestId);
        clearTimeout(entry.timer);

        if (msg.type === FrameType.ERR) {
          try {
            const errObj = JSON.parse(textDecoder.decode(msg.payload));
            entry.reject(new P2PError(errObj.code || 'INTERNAL_ERROR', errObj.message || 'RPC error'));
          } catch {
            entry.reject(new P2PError('INTERNAL_ERROR', textDecoder.decode(msg.payload)));
          }
          break;
        }

        if (msg.isBinary) {
          entry.resolve(msg.payload);
        } else if (msg.payload.byteLength === 0) {
          entry.resolve(null);
        } else {
          try {
            entry.resolve(JSON.parse(textDecoder.decode(msg.payload)));
          } catch (e) {
            entry.reject(new P2PError('ERR_BAD_RESPONSE', `Invalid JSON response: ${e.message}`));
          }
        }
        break;
      }
      case FrameType.PUSH: {
        if (msg.isBinary) break;
        let env;
        try {
          env = JSON.parse(textDecoder.decode(msg.payload));
        } catch {
          break;
        }
        if (!env || typeof env.event !== 'string') break;
        const handlers = this._pushHandlers.get(env.event);
        if (handlers) {
          for (const fn of handlers) {
            queueMicrotask(() => {
              try {
                fn(env.data);
              } catch {
                // Ignore user push listener exceptions.
              }
            });
          }
        }
        break;
      }
      default:
        break;
    }
  }

  async rpc(method, params = {}, options = {}) {
    if (this.state !== 'connected' || !this._rpcDC || this._rpcDC.readyState !== 'open') {
      throw new P2PError('ERR_NOT_CONNECTED', 'P2P client is not connected');
    }
    if (typeof method !== 'string' || method.length === 0) {
      throw new P2PError('ERR_INVALID_ARGUMENT', 'RPC method name must be a non-empty string');
    }

    const requestId = this._allocRequestId();
    const timeoutMs = options.timeoutMs ?? this.rpcTimeoutMs;
    const wireBytes = textEncoder.encode(JSON.stringify({ method, params }));

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingCalls.delete(requestId);
        reject(new P2PError('ERR_RPC_TIMEOUT', `RPC "${method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      this._pendingCalls.set(requestId, { resolve, reject, timer });

      this._sendLogical(FrameType.REQ, false, requestId, wireBytes).catch((err) => {
        if (this._pendingCalls.delete(requestId)) {
          clearTimeout(timer);
          reject(err);
        }
      });
    });
  }

  async ping(payload = new Uint8Array(0), timeoutMs = 10000) {
    if (this.state !== 'connected' || !this._rpcDC || this._rpcDC.readyState !== 'open') {
      throw new P2PError('ERR_NOT_CONNECTED', 'P2P client is not connected');
    }
    const requestId = this._allocRequestId();
    const bytes = typeof payload === 'string' ? textEncoder.encode(payload) : toUint8Array(payload);

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingPings.delete(requestId);
        reject(new P2PError('ERR_PING_TIMEOUT', `Ping timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      this._pendingPings.set(requestId, { resolve, reject, timer });
      this._sendLogical(FrameType.PING, true, requestId, bytes).catch((err) => {
        if (this._pendingPings.delete(requestId)) {
          clearTimeout(timer);
          reject(err);
        }
      });
    });
  }

  close() {
    this._connSeq++;
    const closeErr = new P2PError('ERR_CLIENT_CLOSED', 'Client closed');
    if (this._cancelPendingConnect) {
      this._cancelPendingConnect(closeErr, 'disconnected');
      return;
    }
    this._cleanupTransport('disconnected', closeErr);
  }

  _closeSignalingWS() {
    const ws = this._ws;
    this._ws = null;
    if (ws) {
      ws.onclose = null;
      ws.onerror = null;
      ws.onmessage = null;
      try {
        ws.close();
      } catch {
        // Ignore close errors.
      }
    }
  }

  _cleanupTransport(targetState, reasonErr) {
    if (this._transportAbort) {
      this._transportAbort.abort();
      this._transportAbort = null;
    }
    this._frameWriteChain = Promise.resolve();
    this._pushChain = Promise.resolve();

    this._closeSignalingWS();

    if (this._rpcDC) {
      const dc = this._rpcDC;
      this._rpcDC = null;
      dc.onopen = null;
      dc.onmessage = null;
      dc.onclose = null;
      try {
        dc.close();
      } catch {
        // Ignore.
      }
    }

    if (this._pc) {
      const pc = this._pc;
      this._pc = null;
      pc.onicecandidate = null;
      pc.oniceconnectionstatechange = null;
      pc.onconnectionstatechange = null;
      try {
        pc.close();
      } catch {
        // Ignore.
      }
    }

    const err = reasonErr || new P2PError('ERR_DISCONNECTED', 'Connection closed');
    for (const [, pending] of this._pendingCalls) {
      clearTimeout(pending.timer);
      pending.reject(err);
    }
    this._pendingCalls.clear();

    for (const [, pending] of this._pendingPings) {
      clearTimeout(pending.timer);
      pending.reject(err);
    }
    this._pendingPings.clear();

    this._setState(targetState);
  }
}
