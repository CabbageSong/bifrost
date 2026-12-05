// p2p-sdk.js — Browser-native ES Module SDK for p2p-web (Zero external dependencies)

export const PROTOCOL_VERSION = 0x01;
export const HEADER_SIZE = 16;
export const MAX_FRAME_SIZE = 16 * 1024; // 16384 bytes
export const MAX_CHUNK_PAYLOAD_SIZE = MAX_FRAME_SIZE - HEADER_SIZE; // 16368 bytes
export const MAX_STREAM_CHUNK_SIZE = MAX_FRAME_SIZE - 1; // 16383 bytes

export const LOW_WATER_MARK = 64 * 1024; // 64 KiB
export const HIGH_WATER_MARK = 256 * 1024; // 256 KiB

export const INITIAL_STREAM_WINDOW_BYTES = 4 * 1024 * 1024; // 4 MiB initial receiver window
export const STREAM_WINDOW_ACK_STEP = 512 * 1024; // 512 KiB credit replenishment step
export const DOWNLOAD_WRITE_BATCH_BYTES = 256 * 1024; // 256 KiB disk write coalescing cap

export const DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024; // 4 MiB
export const DEFAULT_MAX_IN_FLIGHT = 32;
export const DEFAULT_REASSEMBLY_TTL_MS = 30 * 1000; // 30s idle fragment timeout
export const DEFAULT_MAX_STREAM_BUFFER_BYTES = 16 * 1024 * 1024; // 16 MiB client consumer safety cap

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

export const StreamFrameType = Object.freeze({
  DATA: 0x01,
  EOF: 0x02,
  ABORT: 0x03,
  WINDOW: 0x04,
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

// FIPS 180-4 incremental SHA-256 (constant ~256B memory regardless of stream size)
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export class IncrementalSHA256 {
  constructor() {
    this._h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    this._block = new Uint8Array(64);
    this._blockView = new DataView(this._block.buffer);
    this._w = new Uint32Array(64);
    this._bufLen = 0;
    this._totalBytes = 0;
    this._finalized = false;
  }

  update(chunkInput) {
    if (this._finalized) {
      throw new Error('SHA256 already finalized');
    }
    const data = toUint8Array(chunkInput);
    let offset = 0;
    let remaining = data.byteLength;
    this._totalBytes += remaining;

    if (this._bufLen > 0 && this._bufLen + remaining >= 64) {
      const need = 64 - this._bufLen;
      this._block.set(data.subarray(0, need), this._bufLen);
      this._compressBlock(this._blockView, 0);
      this._bufLen = 0;
      offset += need;
      remaining -= need;
    }

    if (remaining >= 64) {
      const directView = new DataView(data.buffer, data.byteOffset, data.byteLength);
      while (remaining >= 64) {
        this._compressBlock(directView, offset);
        offset += 64;
        remaining -= 64;
      }
    }

    if (remaining > 0) {
      this._block.set(data.subarray(offset, offset + remaining), this._bufLen);
      this._bufLen += remaining;
    }
    return this;
  }

  digest() {
    if (this._finalized) {
      throw new Error('SHA256 already finalized');
    }
    this._finalized = true;

    this._block[this._bufLen++] = 0x80;
    if (this._bufLen > 56) {
      this._block.fill(0, this._bufLen, 64);
      this._compressBlock(this._blockView, 0);
      this._bufLen = 0;
    }
    this._block.fill(0, this._bufLen, 56);

    const highBits = Math.floor(this._totalBytes / 0x20000000) >>> 0;
    const lowBits = (this._totalBytes << 3) >>> 0;
    this._blockView.setUint32(56, highBits, false);
    this._blockView.setUint32(60, lowBits, false);
    this._compressBlock(this._blockView, 0);

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) {
      outView.setUint32(i * 4, this._h[i], false);
    }
    return out;
  }

  _compressBlock(view, byteOffset) {
    const w = this._w;
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(byteOffset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const s0 = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) >>> 0;
      const y = w[i - 2];
      const s1 = (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = this._h[0];
    let b = this._h[1];
    let c = this._h[2];
    let d = this._h[3];
    let e = this._h[4];
    let f = this._h[5];
    let g = this._h[6];
    let h = this._h[7];

    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    this._h[0] = (this._h[0] + a) >>> 0;
    this._h[1] = (this._h[1] + b) >>> 0;
    this._h[2] = (this._h[2] + c) >>> 0;
    this._h[3] = (this._h[3] + d) >>> 0;
    this._h[4] = (this._h[4] + e) >>> 0;
    this._h[5] = (this._h[5] + f) >>> 0;
    this._h[6] = (this._h[6] + g) >>> 0;
    this._h[7] = (this._h[7] + h) >>> 0;
  }
}

function bytesEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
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

export function encodeStreamData(chunkInput) {
  const bytes = toUint8Array(chunkInput);
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_STREAM_CHUNK_SIZE) {
    throw new P2PError('ERR_INVALID_STREAM_FRAME', `Stream DATA payload length ${bytes.byteLength} out of bounds [1, 16383]`);
  }
  const frame = new Uint8Array(1 + bytes.byteLength);
  frame[0] = StreamFrameType.DATA;
  frame.set(bytes, 1);
  return frame;
}

export function encodeStreamEOF(sha256Bytes = null) {
  if (sha256Bytes == null) {
    return new Uint8Array([StreamFrameType.EOF]);
  }
  const sum = toUint8Array(sha256Bytes);
  if (sum.byteLength !== 32) {
    throw new P2PError('ERR_INVALID_STREAM_FRAME', 'Stream EOF SHA-256 digest must be 32 bytes');
  }
  const frame = new Uint8Array(33);
  frame[0] = StreamFrameType.EOF;
  frame.set(sum, 1);
  return frame;
}

export function encodeStreamAbort(reason = 'stream aborted') {
  const raw = textEncoder.encode(String(reason));
  const slice = raw.byteLength > MAX_STREAM_CHUNK_SIZE ? raw.subarray(0, MAX_STREAM_CHUNK_SIZE) : raw;
  const frame = new Uint8Array(1 + slice.byteLength);
  frame[0] = StreamFrameType.ABORT;
  frame.set(slice, 1);
  return frame;
}

export function encodeStreamWindow(deltaBytes) {
  const delta = deltaBytes >>> 0;
  if (delta === 0) {
    throw new P2PError('ERR_INVALID_STREAM_FRAME', 'WINDOW_UPDATE delta must be > 0');
  }
  const frame = new Uint8Array(5);
  const view = new DataView(frame.buffer);
  view.setUint8(0, StreamFrameType.WINDOW);
  view.setUint32(1, delta, false);
  return frame;
}

export function parseStreamFrame(rawInput) {
  let raw;
  try {
    raw = toUint8Array(rawInput);
  } catch {
    throw new P2PError('ERR_INVALID_STREAM_FRAME', 'Stream frame must be binary buffer');
  }
  if (raw.byteLength < 1 || raw.byteLength > MAX_FRAME_SIZE) {
    throw new P2PError('ERR_INVALID_STREAM_FRAME', `Stream frame length ${raw.byteLength} out of bounds [1, 16384]`);
  }
  const type = raw[0];
  const body = raw.subarray(1);

  switch (type) {
    case StreamFrameType.DATA: {
      if (body.byteLength === 0) {
        throw new P2PError('ERR_INVALID_STREAM_FRAME', 'Empty stream DATA frame');
      }
      const copy = new Uint8Array(body.byteLength);
      copy.set(body);
      return { type, payload: copy };
    }
    case StreamFrameType.EOF: {
      if (body.byteLength !== 0 && body.byteLength !== 32) {
        throw new P2PError('ERR_INVALID_STREAM_FRAME', `Invalid EOF payload length ${body.byteLength}`);
      }
      let sha256 = null;
      if (body.byteLength === 32) {
        sha256 = new Uint8Array(32);
        sha256.set(body);
      }
      return { type, sha256 };
    }
    case StreamFrameType.ABORT: {
      return { type, reason: textDecoder.decode(body) || 'stream aborted by peer' };
    }
    case StreamFrameType.WINDOW: {
      if (body.byteLength !== 4) {
        throw new P2PError('ERR_INVALID_STREAM_FRAME', `Invalid WINDOW_UPDATE length ${body.byteLength}`);
      }
      const view = new DataView(body.buffer, body.byteOffset, 4);
      const delta = view.getUint32(0, false);
      if (delta === 0) {
        throw new P2PError('ERR_INVALID_STREAM_FRAME', 'Zero WINDOW_UPDATE delta');
      }
      return { type, delta };
    }
    default:
      throw new P2PError('ERR_INVALID_STREAM_FRAME', `Unknown stream frame type 0x${type.toString(16)}`);
  }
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

function inferFilenameFromParams(params) {
  if (!params || typeof params !== 'object') return '';
  const candidate = params.filename || params.name || params.path;
  if (typeof candidate !== 'string' || !candidate.trim()) return '';
  const normalized = candidate.trim().replace(/\\/g, '/').replace(/\/+$/, '');
  const idx = normalized.lastIndexOf('/');
  const base = idx >= 0 ? normalized.slice(idx + 1) : normalized;
  return base && base !== '.' && base !== '..' ? base : '';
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
    this.streamOpenTimeoutMs = options.streamOpenTimeoutMs ?? 15000;
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
    this.maxStreamBufferBytes = options.maxStreamBufferBytes ?? DEFAULT_MAX_STREAM_BUFFER_BYTES;
    this.WebSocketImpl = options.WebSocketImpl || globalThis.WebSocket;
    this.RTCPeerConnectionImpl = options.RTCPeerConnectionImpl || globalThis.RTCPeerConnection;

    this.state = 'disconnected';
    this.clientId = null;
    this.roomId = null;

    this._listeners = new Map();
    this._pushHandlers = new Map();
    this._pendingCalls = new Map();
    this._pendingPings = new Map();
    this._activeStreams = new Set();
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

  // Negotiates an isolated "stream:<stream_id>" DataChannel via RPC and returns an AsyncIterable
  // yielding Uint8Array chunks with end-to-end SHA-256 verification (when EOF carries a 32B digest).
  async openReadStream(method, params = {}, options = {}) {
    if (this.state !== 'connected' || !this._pc) {
      throw new P2PError('ERR_NOT_CONNECTED', 'P2P client is not connected');
    }
    if (options.signal?.aborted) {
      throw new P2PError('ERR_STREAM_ABORTED', 'Stream cancelled before start');
    }

    const meta = await this.rpc(method, params, options);
    if (!meta || typeof meta.stream_id !== 'string' || !meta.stream_id) {
      throw new P2PError('ERR_BAD_STREAM_META', 'RPC did not return a valid stream_id');
    }
    if (options.signal?.aborted) {
      this._abortUnusedStreamTicket(meta.stream_id, 'stream cancelled during negotiation');
      throw new P2PError('ERR_STREAM_ABORTED', 'Stream cancelled during negotiation');
    }

    return this._attachReadStream(meta, options);
  }

  _attachReadStream(meta, options = {}) {
    if (!this._pc || this.state !== 'connected') {
      throw new P2PError('ERR_NOT_CONNECTED', 'P2P connection closed before opening stream channel');
    }

    const expectedSize = typeof meta.size === 'number' && meta.size > 0 ? meta.size : 0;
    const dc = this._pc.createDataChannel(`stream:${meta.stream_id}`, { ordered: true });
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = LOW_WATER_MARK;

    const hasher = new IncrementalSHA256();
    const queue = [];
    let bufferedBytes = 0;
    let totalReceivedBytes = 0;
    let unackedConsumedBytes = 0;
    let waitingResolver = null;
    let doneEOF = false;
    let fatalErr = null;
    let closedByUs = false;
    let pendingAbortOnOpen = null;
    let iteratorConsumed = false;

    const streamHandle = {
      abort: (err) => failStream(err, false),
    };
    this._activeStreams.add(streamHandle);

    const openTimeoutMs = options.streamOpenTimeoutMs ?? this.streamOpenTimeoutMs;
    let openTimer = setTimeout(() => {
      openTimer = null;
      failStream(new P2PError('ERR_STREAM_TIMEOUT', `Stream "${meta.stream_id}" DataChannel open timed out`), true);
    }, openTimeoutMs);

    // Guard against unconsumed openReadStream handles leaking resources if never iterated.
    let unconsumedTimer = setTimeout(() => {
      unconsumedTimer = null;
      if (!iteratorConsumed && !doneEOF && !fatalErr) {
        failStream(new P2PError('ERR_STREAM_TIMEOUT', 'Stream was not consumed within timeout'), true);
      }
    }, openTimeoutMs);

    const clearTimers = () => {
      if (openTimer !== null) {
        clearTimeout(openTimer);
        openTimer = null;
      }
      if (unconsumedTimer !== null) {
        clearTimeout(unconsumedTimer);
        unconsumedTimer = null;
      }
    };

    const wakeConsumer = () => {
      if (waitingResolver) {
        const r = waitingResolver;
        waitingResolver = null;
        r();
      }
    };

    const acknowledgeConsumed = (bytesCount) => {
      if (doneEOF || fatalErr || closedByUs) return;
      unackedConsumedBytes += bytesCount;
      if (unackedConsumedBytes >= STREAM_WINDOW_ACK_STEP && dc.readyState === 'open') {
        const grant = unackedConsumedBytes;
        unackedConsumedBytes = 0;
        try {
          dc.send(encodeStreamWindow(grant));
        } catch {
          // Ignore send error if channel is closing.
        }
      }
    };

    const closeChannel = (sendAbortReason = null) => {
      if (closedByUs) return;
      clearTimers();
      this._activeStreams.delete(streamHandle);
      options.signal?.removeEventListener('abort', onExternalAbort);

      // If cancelling while still connecting, wait briefly for open to deliver ABORT to Host.
      if (sendAbortReason && dc.readyState === 'connecting') {
        closedByUs = true;
        pendingAbortOnOpen = sendAbortReason;
        dc.onmessage = null;
        const abortFallback = setTimeout(() => {
          dc.onopen = null;
          dc.onclose = null;
          dc.onerror = null;
          try {
            dc.close();
          } catch {
            // Ignore.
          }
        }, 3000);
        const clearFallback = () => clearTimeout(abortFallback);
        dc.onclose = clearFallback;
        dc.onerror = clearFallback;
        dc.onopen = () => {
          clearFallback();
          try {
            dc.send(encodeStreamAbort(pendingAbortOnOpen));
          } catch {
            // Ignore.
          }
          try {
            dc.close();
          } catch {
            // Ignore.
          }
        };
        return;
      }

      closedByUs = true;
      dc.onopen = null;
      dc.onmessage = null;
      dc.onclose = null;
      dc.onerror = null;

      if (sendAbortReason && dc.readyState === 'open') {
        try {
          dc.send(encodeStreamAbort(sendAbortReason));
        } catch {
          // Ignore send failure during teardown.
        }
      }
      try {
        dc.close();
      } catch {
        // Ignore close failure.
      }
    };

    const failStream = (err, notifyPeerAbort = false) => {
      if (doneEOF || fatalErr) return;
      fatalErr = err instanceof P2PError ? err : new P2PError('ERR_STREAM_ABORTED', err?.message || 'Stream failed');
      queue.length = 0;
      bufferedBytes = 0;
      closeChannel(notifyPeerAbort ? fatalErr.message : null);
      wakeConsumer();
    };

    const onExternalAbort = () => {
      failStream(new P2PError('ERR_STREAM_ABORTED', 'Stream cancelled by caller'), true);
    };
    if (options.signal) {
      if (options.signal.aborted) {
        onExternalAbort();
      } else {
        options.signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    dc.onopen = () => {
      if (openTimer !== null) {
        clearTimeout(openTimer);
        openTimer = null;
      }
      if (unackedConsumedBytes >= STREAM_WINDOW_ACK_STEP && !doneEOF && !fatalErr) {
        const grant = unackedConsumedBytes;
        unackedConsumedBytes = 0;
        try {
          dc.send(encodeStreamWindow(grant));
        } catch {
          // Ignore.
        }
      }
    };

    dc.onerror = () => {
      failStream(new P2PError('ERR_STREAM_FAILED', 'Stream DataChannel error'), false);
    };

    dc.onclose = () => {
      clearTimers();
      this._activeStreams.delete(streamHandle);
      if (!doneEOF && !fatalErr) {
        fatalErr = new P2PError('ERR_STREAM_CLOSED', 'Stream DataChannel closed before EOF');
        wakeConsumer();
      }
    };

    dc.onmessage = (ev) => {
      if (doneEOF || fatalErr) return;
      let parsed;
      try {
        parsed = parseStreamFrame(ev.data);
      } catch (err) {
        failStream(err, true);
        return;
      }

      if (parsed.type === StreamFrameType.DATA) {
        const chunk = parsed.payload;
        totalReceivedBytes += chunk.byteLength;
        if (expectedSize > 0 && totalReceivedBytes > expectedSize) {
          failStream(
            new P2PError('ERR_STREAM_TRUNCATED', `Stream exceeded declared size ${expectedSize}`),
            true
          );
          return;
        }
        if (bufferedBytes + chunk.byteLength > this.maxStreamBufferBytes) {
          failStream(
            new P2PError('ERR_STREAM_BUFFER_OVERFLOW', 'Stream consumer fell behind safety buffer limit'),
            true
          );
          return;
        }
        hasher.update(chunk);
        queue.push(chunk);
        bufferedBytes += chunk.byteLength;
        wakeConsumer();
        return;
      }

      if (parsed.type === StreamFrameType.EOF) {
        if (expectedSize > 0 && totalReceivedBytes !== expectedSize) {
          failStream(
            new P2PError(
              'ERR_STREAM_TRUNCATED',
              `Stream ended at ${totalReceivedBytes} bytes, expected ${expectedSize}`
            ),
            false
          );
          return;
        }
        if (parsed.sha256) {
          const actualDigest = hasher.digest();
          if (!bytesEqual(actualDigest, parsed.sha256)) {
            failStream(new P2PError('ERR_CHECKSUM_MISMATCH', 'Stream SHA-256 digest mismatch at EOF'), false);
            return;
          }
        }
        doneEOF = true;
        closeChannel(null);
        wakeConsumer();
        return;
      }

      if (parsed.type === StreamFrameType.ABORT) {
        failStream(new P2PError('ERR_STREAM_ABORTED', parsed.reason), false);
      }
    };

    const cancel = (reason = 'stream cancelled') => {
      failStream(new P2PError('ERR_STREAM_ABORTED', reason), true);
    };

    const coalescedMaxBytes = options.coalesceBytes > 0 ? options.coalesceBytes : 0;

    return {
      streamId: meta.stream_id,
      filename: meta.filename || '',
      size: expectedSize,
      mime: meta.mime || 'application/octet-stream',
      cancel,
      [Symbol.asyncIterator]() {
        if (iteratorConsumed) {
          throw new P2PError('ERR_INVALID_STATE', 'Stream async iterator can only be consumed once');
        }
        iteratorConsumed = true;
        if (unconsumedTimer !== null) {
          clearTimeout(unconsumedTimer);
          unconsumedTimer = null;
        }
        return {
          async next() {
            while (true) {
              if (queue.length > 0) {
                if (coalescedMaxBytes > 0 && queue.length > 1 && queue[0].byteLength < coalescedMaxBytes) {
                  let batchLen = 0;
                  let count = 0;
                  while (count < queue.length && batchLen + queue[count].byteLength <= coalescedMaxBytes) {
                    batchLen += queue[count].byteLength;
                    count++;
                  }
                  if (count > 1) {
                    const merged = new Uint8Array(batchLen);
                    let offset = 0;
                    for (let i = 0; i < count; i++) {
                      const part = queue.shift();
                      merged.set(part, offset);
                      offset += part.byteLength;
                    }
                    bufferedBytes -= batchLen;
                    acknowledgeConsumed(batchLen);
                    return { value: merged, done: false };
                  }
                }
                const chunk = queue.shift();
                bufferedBytes -= chunk.byteLength;
                acknowledgeConsumed(chunk.byteLength);
                return { value: chunk, done: false };
              }
              if (fatalErr) {
                throw fatalErr;
              }
              if (doneEOF) {
                return { value: undefined, done: true };
              }
              await new Promise((resolve) => {
                waitingResolver = resolve;
              });
            }
          },
          async return() {
            if (!doneEOF && !fatalErr) {
              cancel('consumer stopped reading stream');
            }
            return { value: undefined, done: true };
          },
        };
      },
    };
  }

  _abortUnusedStreamTicket(streamId, reason) {
    if (!this._pc || this.state !== 'connected' || !streamId) return;
    try {
      const dc = this._pc.createDataChannel(`stream:${streamId}`, { ordered: true });
      dc.binaryType = 'arraybuffer';
      const timer = setTimeout(() => {
        try {
          dc.close();
        } catch {
          // Ignore.
        }
      }, 3000);
      const cleanupTimer = () => clearTimeout(timer);
      dc.onclose = cleanupTimer;
      dc.onerror = cleanupTimer;
      dc.onopen = () => {
        cleanupTimer();
        try {
          dc.send(encodeStreamAbort(reason));
        } catch {
          // Ignore.
        }
        try {
          dc.close();
        } catch {
          // Ignore.
        }
      };
    } catch {
      // Ignore cleanup errors.
    }
  }

  // Streams a large file directly to disk via Chromium's File System Access API (zero Blob buffering, anti-OOM).
  // Throws ERR_UNSUPPORTED_BROWSER immediately without fallback if window.showSaveFilePicker is unavailable.
  async downloadStream(options = {}) {
    const {
      method,
      params = {},
      suggestedName,
      fileHandle: providedHandle = null,
      showSaveFilePicker: customPicker = null,
      pickerAfterRpc = false,
      onProgress = null,
      signal = null,
      timeoutMs,
      streamOpenTimeoutMs,
    } = options;

    const hasCustomPicker = typeof customPicker === 'function';
    const hasWindowPicker = typeof globalThis.window?.showSaveFilePicker === 'function';
    if (!providedHandle && !hasCustomPicker && !hasWindowPicker) {
      throw new P2PError(
        'ERR_UNSUPPORTED_BROWSER',
        'File System Access API is required; please use a Chromium-based browser'
      );
    }
    if (this.state !== 'connected' || !this._pc) {
      throw new P2PError('ERR_NOT_CONNECTED', 'P2P client is not connected');
    }
    if (typeof method !== 'string' || !method) {
      throw new P2PError('ERR_INVALID_ARGUMENT', 'downloadStream requires a non-empty RPC method');
    }
    if (signal?.aborted) {
      throw new P2PError('ERR_STREAM_ABORTED', 'Download cancelled before start');
    }

    // Preserve Window WebIDL receiver binding on real Chromium browsers!
    const invokePicker = hasCustomPicker
      ? (pickerOpts) => customPicker(pickerOpts)
      : (pickerOpts) => globalThis.window.showSaveFilePicker(pickerOpts);

    const inferredName = suggestedName || inferFilenameFromParams(params);
    let handle = providedHandle;

    // Invoke showSaveFilePicker immediately in the synchronous user-gesture frame whenever possible
    // so Chromium Transient User Activation never expires during slow RPC round-trips, and user time
    // spent browsing folders never consumes Host's stream ticket timeout!
    if (!handle && !pickerAfterRpc) {
      handle = await invokePicker({
        suggestedName: inferredName || 'download.bin',
      });
      if (signal?.aborted) {
        throw new P2PError('ERR_STREAM_ABORTED', 'Download cancelled');
      }
    }

    const meta = await this.rpc(method, params, { timeoutMs });
    if (!meta || typeof meta.stream_id !== 'string' || !meta.stream_id) {
      throw new P2PError('ERR_BAD_STREAM_META', 'RPC did not return a valid stream_id');
    }
    if (signal?.aborted) {
      this._abortUnusedStreamTicket(meta.stream_id, 'download cancelled');
      throw new P2PError('ERR_STREAM_ABORTED', 'Download cancelled');
    }

    if (!handle) {
      try {
        handle = await invokePicker({
          suggestedName: suggestedName || meta.filename || inferredName || 'download.bin',
        });
      } catch (pickerErr) {
        this._abortUnusedStreamTicket(meta.stream_id, 'file save picker cancelled');
        throw pickerErr;
      }
      if (signal?.aborted) {
        this._abortUnusedStreamTicket(meta.stream_id, 'download cancelled');
        throw new P2PError('ERR_STREAM_ABORTED', 'Download cancelled');
      }
    }

    let writable;
    try {
      writable = await handle.createWritable();
    } catch (openErr) {
      this._abortUnusedStreamTicket(meta.stream_id, 'failed to open writable file stream');
      throw openErr;
    }

    let receivedBytes = 0;
    const totalBytes = typeof meta.size === 'number' && meta.size > 0 ? meta.size : 0;

    try {
      const stream = this._attachReadStream(meta, {
        signal,
        streamOpenTimeoutMs,
        coalesceBytes: DOWNLOAD_WRITE_BATCH_BYTES,
      });
      for await (const chunk of stream) {
        await writable.write(chunk);
        receivedBytes += chunk.byteLength;
        if (typeof onProgress === 'function') {
          try {
            onProgress({ receivedBytes, totalBytes });
          } catch {
            // Ignore progress callback exceptions.
          }
        }
      }
      await writable.close();
      return {
        streamId: meta.stream_id,
        filename: meta.filename || inferredName || '',
        bytesWritten: receivedBytes,
      };
    } catch (err) {
      try {
        await writable.abort();
      } catch {
        // Ignore abort cleanup error.
      }
      throw err;
    }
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

    const err = reasonErr || new P2PError('ERR_DISCONNECTED', 'Connection closed');

    for (const s of Array.from(this._activeStreams)) {
      s.abort(err);
    }
    this._activeStreams.clear();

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
