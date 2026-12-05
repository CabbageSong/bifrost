import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  FrameReassembler,
  FrameType,
  HIGH_WATER_MARK,
  IncrementalSHA256,
  MAX_CHUNK_PAYLOAD_SIZE,
  MAX_FRAME_SIZE,
  MAX_STREAM_CHUNK_SIZE,
  P2PClient,
  P2PError,
  StreamFrameType,
  encodeStreamAbort,
  encodeStreamData,
  encodeStreamEOF,
  parseStreamFrame,
  sendFrameWithBackpressure,
  splitFrames,
} from './p2p-sdk.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

test('sdk/p2p-sdk.js and example copies stay byte-identical', () => {
  const sdkBytes = fs.readFileSync(new URL('./p2p-sdk.js', import.meta.url));
  const helloBytes = fs.readFileSync(new URL('../examples/hello-web/p2p-sdk.js', import.meta.url));
  const browserBytes = fs.readFileSync(new URL('../examples/file-browser/p2p-sdk.js', import.meta.url));
  assert.equal(Buffer.compare(sdkBytes, helloBytes), 0, 'hello-web p2p-sdk.js drifted from sdk/p2p-sdk.js');
  assert.equal(Buffer.compare(sdkBytes, browserBytes), 0, 'file-browser p2p-sdk.js drifted from sdk/p2p-sdk.js');
});

test('splitFrames and FrameReassembler enforce <=16KB frames, DataView inputs, and idle TTL refresh', () => {
  for (const size of [0, 1, MAX_CHUNK_PAYLOAD_SIZE, MAX_CHUNK_PAYLOAD_SIZE + 1, 90 * 1024]) {
    const payload = new Uint8Array(size);
    for (let i = 0; i < size; i++) payload[i] = i & 0xff;

    const frames = splitFrames(FrameType.RESP, true, 77, payload);
    const reassembler = new FrameReassembler(4 * 1024 * 1024, 32, 100);

    let result = null;
    frames.forEach((f, idx) => {
      assert.ok(f.byteLength <= MAX_FRAME_SIZE, `frame ${idx} exceeded 16KB`);
      // Advance simulated time by 60ms per chunk (< 100ms idle TTL, but total > 100ms across 6 chunks)
      // to verify idle TTL refreshes on every valid fragment!
      const out = reassembler.push(f, 1000 + idx * 60);
      if (idx < frames.length - 1) {
        assert.equal(out, null);
      } else {
        result = out;
      }
    });

    assert.ok(result);
    assert.equal(result.type, FrameType.RESP);
    assert.equal(result.isBinary, true);
    assert.equal(result.requestId, 77);
    assert.deepEqual(result.payload, payload);
  }

  // Verify DataView input is preserved accurately without truncation.
  const backing = new Uint8Array([9, 8, 7, 6, 5]).buffer;
  const dv = new DataView(backing, 1, 3);
  const dvFrames = splitFrames(FrameType.PING, true, 5, dv);
  const msg = new FrameReassembler().push(dvFrames[0]);
  assert.deepEqual(msg.payload, new Uint8Array([8, 7, 6]));
});

test('FrameReassembler rejects oversized, malformed, and flood frames, and prunes expired fragments', () => {
  const r = new FrameReassembler(64 * 1024, 1, 50);

  assert.throws(() => r.push(new Uint8Array(MAX_FRAME_SIZE + 1)), { code: 'ERR_INVALID_FRAME' });

  const badVer = new Uint8Array(16);
  badVer[0] = 0x99;
  badVer[1] = FrameType.REQ;
  assert.throws(() => r.push(badVer), { code: 'ERR_UNSUPPORTED_VERSION' });

  const huge = new Uint8Array(20);
  const view = new DataView(huge.buffer);
  view.setUint8(0, 0x01);
  view.setUint8(1, FrameType.REQ);
  view.setUint8(2, 0x01); // MORE_FRAGMENTS
  view.setUint32(4, 1, false);
  view.setUint32(8, 100 * 1024 * 1024, false);
  assert.throws(() => r.push(huge), { code: 'ERR_MESSAGE_TOO_LARGE' });

  // Fill inflight slot (maxInFlight = 1) at t=100, then let it expire at t=200 so a new stream succeeds.
  const firstFrag = splitFrames(FrameType.REQ, false, 10, new Uint8Array(20000))[0];
  assert.equal(r.push(firstFrag, 100), null);

  const secondStreamFrames = splitFrames(FrameType.REQ, false, 11, new Uint8Array(20000));
  assert.throws(() => r.push(secondStreamFrames[0], 120), { code: 'ERR_TOO_MANY_IN_FLIGHT' });
  assert.equal(r.push(secondStreamFrames[0], 200), null);
});

test('sendFrameWithBackpressure enforces <=16KB cap, pauses at HighWaterMark, and aborts cleanly', async () => {
  const listeners = new Map();
  const fakeDC = {
    readyState: 'open',
    bufferedAmount: HIGH_WATER_MARK - 1024,
    sent: 0,
    send(frame) {
      this.sent++;
      this.bufferedAmount += frame.byteLength;
    },
    addEventListener(ev, fn) {
      if (!listeners.has(ev)) listeners.set(ev, new Set());
      listeners.get(ev).add(fn);
    },
    removeEventListener(ev, fn) {
      listeners.get(ev)?.delete(fn);
    },
  };

  await assert.rejects(
    () => sendFrameWithBackpressure(fakeDC, new Uint8Array(MAX_FRAME_SIZE + 1)),
    { code: 'ERR_FRAME_TOO_LARGE' }
  );

  let finished = false;
  const p = sendFrameWithBackpressure(fakeDC, new Uint8Array(4096)).then(() => {
    finished = true;
  });

  await new Promise((r) => setTimeout(r, 15));
  assert.equal(finished, false, 'must stay paused while bufferedAmount >= HIGH_WATER_MARK');

  fakeDC.bufferedAmount = 32 * 1024;
  for (const fn of listeners.get('bufferedamountlow') || []) fn();
  await p;
  assert.equal(finished, true);

  // AbortSignal immediately unblocks stalled backpressure wait without needing DC close event.
  fakeDC.bufferedAmount = HIGH_WATER_MARK + 4096;
  const ac = new AbortController();
  const abortPromise = sendFrameWithBackpressure(fakeDC, new Uint8Array(1024), HIGH_WATER_MARK, ac.signal);
  setTimeout(() => ac.abort(), 10);
  await assert.rejects(() => abortPromise, { code: 'ERR_CHANNEL_CLOSED' });
});

test('P2PClient close() during connecting rejects immediately and allows clean reconnect', async () => {
  let attempt = 0;
  let dcInstance = null;

  class StalledThenGoodWS {
    constructor() {
      attempt++;
      this.readyState = 1;
      if (attempt === 2) {
        queueMicrotask(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: 'ready',
              client_id: 'c_2',
              room_id: 'demo',
              ice_servers: [{ urls: ['  stun:stun.l.google.com:19302  '] }],
            }),
          });
        });
      }
    }
    send(str) {
      const m = JSON.parse(str);
      if (m.type === 'offer') {
        this.onmessage?.({ data: JSON.stringify({ type: 'answer', sdp: 'v=0' }) });
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  class SimplePC {
    constructor(cfg) {
      this.cfg = cfg;
    }
    createDataChannel() {
      dcInstance = {
        readyState: 'connecting',
        bufferedAmount: 0,
        send() {},
        close() {},
      };
      return dcInstance;
    }
    async createOffer() {
      return { type: 'offer', sdp: 'v=0' };
    }
    async setLocalDescription() {}
    async setRemoteDescription() {
      queueMicrotask(() => {
        dcInstance.readyState = 'open';
        dcInstance.onopen?.();
      });
    }
    close() {}
  }

  const client = new P2PClient({
    signalUrl: 'ws://demo.example.com/_p2p/signal',
    connectTimeoutMs: 10000,
    WebSocketImpl: StalledThenGoodWS,
    RTCPeerConnectionImpl: SimplePC,
  });

  const firstConnect = client.connect();
  client.close();

  await assert.rejects(() => firstConnect, { code: 'ERR_CLIENT_CLOSED' });
  assert.equal(client.state, 'disconnected');

  // Immediate reconnect must succeed without waiting 10s!
  await client.connect();
  assert.equal(client.state, 'connected');
  client.close();
});

test('P2PClient connects (stripping TURN), tolerates empty/bad ICE, handles RPC, >16KB binary, and Push', async () => {
  let wsInstance = null;
  let pcInstance = null;
  let dcInstance = null;

  class MockWS {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.sent = [];
      this.closed = false;
      wsInstance = this;
      queueMicrotask(() => {
        this.onmessage?.({
          data: JSON.stringify({
            type: 'ready',
            client_id: 'c_mock1',
            room_id: 'demo',
            ice_servers: [
              { urls: ['  stun:stun.l.google.com:19302 ', 'turn:forbidden.relay:3478'] },
            ],
          }),
        });
      });
    }
    send(str) {
      const msg = JSON.parse(str);
      this.sent.push(msg);
      if (msg.type === 'offer') {
        // Early candidate, empty end-of-candidates, and unsupported candidate that throws in addIceCandidate.
        this.onmessage?.({
          data: JSON.stringify({
            type: 'ice_candidate',
            candidate: { candidate: 'candidate:early 1 udp 1 127.0.0.1 9999 typ host' },
          }),
        });
        this.onmessage?.({
          data: JSON.stringify({
            type: 'ice_candidate',
            candidate: { candidate: '' },
          }),
        });
        this.onmessage?.({
          data: JSON.stringify({
            type: 'ice_candidate',
            candidate: { candidate: 'candidate:bad-throw' },
          }),
        });
        this.onmessage?.({
          data: JSON.stringify({
            type: 'answer',
            sdp: 'v=0-mock-answer',
          }),
        });
      }
    }
    close() {
      this.closed = true;
      this.readyState = 3;
    }
  }

  class MockPC {
    constructor(cfg) {
      this.cfg = cfg;
      this.iceConnectionState = 'new';
      this.connectionState = 'new';
      this.addedCandidates = [];
      this.remoteDesc = null;
      pcInstance = this;
    }
    createDataChannel(label, opts) {
      dcInstance = {
        label,
        opts,
        readyState: 'connecting',
        bufferedAmount: 0,
        bufferedAmountLowThreshold: 0,
        sentFrames: [],
        send(frame) {
          this.sentFrames.push(new Uint8Array(frame));
          handleHostSideFrame(new Uint8Array(frame));
        },
        close() {
          this.readyState = 'closed';
        },
      };
      return dcInstance;
    }
    async createOffer() {
      return { type: 'offer', sdp: 'v=0-mock-offer' };
    }
    async setLocalDescription() {}
    async setRemoteDescription(desc) {
      this.remoteDesc = desc;
      queueMicrotask(() => {
        dcInstance.readyState = 'open';
        dcInstance.onopen?.();
      });
    }
    async addIceCandidate(cand) {
      assert.ok(this.remoteDesc, 'addIceCandidate called before setRemoteDescription!');
      if (cand.candidate.includes('bad-throw')) {
        throw new Error('Unsupported candidate address family');
      }
      this.addedCandidates.push(cand);
    }
    close() {
      this.connectionState = 'closed';
    }
  }

  const hostReassembler = new FrameReassembler();
  function handleHostSideFrame(frame) {
    const msg = hostReassembler.push(frame);
    if (!msg) return;
    if (msg.type === FrameType.PING) {
      for (const f of splitFrames(FrameType.PONG, true, msg.requestId, msg.payload)) {
        dcInstance.onmessage?.({ data: f.buffer });
      }
      return;
    }
    if (msg.type === FrameType.REQ) {
      const req = JSON.parse(dec.decode(msg.payload));
      if (req.method === 'auth.login') {
        const resp = enc.encode(JSON.stringify({ token: 'tok_123' }));
        for (const f of splitFrames(FrameType.RESP, false, msg.requestId, resp)) {
          dcInstance.onmessage?.({ data: f.buffer });
        }
      } else if (req.method === 'fs.denied') {
        const err = enc.encode(JSON.stringify({ code: 'UNAUTHORIZED', message: 'login first' }));
        for (const f of splitFrames(FrameType.ERR, false, msg.requestId, err)) {
          dcInstance.onmessage?.({ data: f.buffer });
        }
      } else if (req.method === 'img.thumb') {
        const bin = new Uint8Array(45 * 1024);
        bin.fill(0x5a);
        for (const f of splitFrames(FrameType.RESP, true, msg.requestId, bin)) {
          dcInstance.onmessage?.({ data: f.buffer });
        }
      }
    }
  }

  const states = [];
  const client = new P2PClient({
    signalUrl: 'ws://demo.example.com/_p2p/signal',
    WebSocketImpl: MockWS,
    RTCPeerConnectionImpl: MockPC,
  });
  client.on('statechange', (s) => states.push(s));

  await client.connect();
  assert.deepEqual(states, ['connecting', 'connected']);
  assert.equal(wsInstance.closed, true, 'signaling WS must close once P2P rpc opens');
  assert.deepEqual(pcInstance.cfg.iceServers, [{ urls: ['stun:stun.l.google.com:19302'] }]);
  assert.equal(pcInstance.addedCandidates.length, 1);

  const login = await client.rpc('auth.login', { user: 'admin', pass: 'secret' });
  assert.equal(login.token, 'tok_123');

  await assert.rejects(() => client.rpc('fs.denied'), (err) => {
    assert.ok(err instanceof P2PError);
    assert.equal(err.code, 'UNAUTHORIZED');
    return true;
  });

  const thumb = await client.rpc('img.thumb', { id: 1 });
  assert.ok(thumb instanceof Uint8Array);
  assert.equal(thumb.byteLength, 45 * 1024);
  assert.equal(thumb[40000], 0x5a);

  const pong = await client.ping('ping-body');
  assert.equal(dec.decode(pong), 'ping-body');

  const pushPromise = new Promise((resolve) => {
    client.onPush('sys.metrics', (data) => resolve(data));
  });
  const bigPush = enc.encode(JSON.stringify({ event: 'sys.metrics', data: { blob: 'x'.repeat(25000) } }));
  for (const f of splitFrames(FrameType.PUSH, false, 0, bigPush)) {
    dcInstance.onmessage?.({ data: f.buffer });
  }
  const pushed = await pushPromise;
  assert.equal(pushed.blob.length, 25000);

  pcInstance.iceConnectionState = 'failed';
  pcInstance.oniceconnectionstatechange();
  assert.equal(client.state, 'failed');
});

test('IncrementalSHA256 matches node:crypto across boundary sizes and arbitrary chunk splits', () => {
  for (const len of [0, 1, 55, 56, 63, 64, 65, 128, 130 * 1024 + 7]) {
    const data = crypto.randomBytes(len);
    const want = new Uint8Array(crypto.createHash('sha256').update(data).digest());

    const inc = new IncrementalSHA256();
    let off = 0;
    while (off < data.length) {
      const step = Math.min(data.length - off, ((off * 13) % 97) + 1);
      inc.update(data.subarray(off, off + step));
      off += step;
    }
    assert.deepEqual(inc.digest(), want, `SHA-256 mismatch at length ${len}`);
  }

  // Verify 64-bit bit-length padding when totalBytes > 4 GiB (highBits > 0).
  const bigHasher = new IncrementalSHA256();
  bigHasher._totalBytes = 0x100000001; // 4 GiB + 1 byte -> 0x800000008 bits
  bigHasher._block[0] = 0x61;
  bigHasher._bufLen = 1;
  bigHasher.digest();
  assert.equal(bigHasher._blockView.getUint32(56, false), 0x00000008);
  assert.equal(bigHasher._blockView.getUint32(60, false), 0x00000008);
});

test('downloadStream rejects non-Chromium browsers, streams to disk with SHA-256 verify, and aborts cleanly', async () => {
  const streamChannels = new Map();
  let rpcDC = null;

  class StreamMockWS {
    constructor() {
      this.readyState = 1;
      queueMicrotask(() => {
        this.onmessage?.({
          data: JSON.stringify({ type: 'ready', client_id: 'c_dl', room_id: 'demo', ice_servers: [] }),
        });
      });
    }
    send(s) {
      if (JSON.parse(s).type === 'offer') {
        this.onmessage?.({ data: JSON.stringify({ type: 'answer', sdp: 'v=0' }) });
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  class StreamMockPC {
    createDataChannel(label) {
      const dc = {
        label,
        readyState: 'connecting',
        bufferedAmount: 0,
        sentFrames: [],
        closed: false,
        send(frame) {
          const bytes = new Uint8Array(frame);
          this.sentFrames.push(bytes);
          if (label === 'rpc') {
            onHostRPC(bytes);
          }
        },
        close() {
          this.closed = true;
          this.readyState = 'closed';
        },
      };
      if (label === 'rpc') {
        rpcDC = dc;
      } else {
        streamChannels.set(label, dc);
        queueMicrotask(() => {
          dc.readyState = 'open';
          dc.onopen?.();
          pumpMockHostStream(label, dc);
        });
      }
      return dc;
    }
    async createOffer() {
      return { type: 'offer', sdp: 'v=0' };
    }
    async setLocalDescription() {}
    async setRemoteDescription() {
      queueMicrotask(() => {
        rpcDC.readyState = 'open';
        rpcDC.onopen?.();
      });
    }
    close() {}
  }

  const fileBytes = crypto.randomBytes(700 * 1024 + 512); // > 655 KiB to trigger WINDOW_UPDATE + batch coalescing!
  const goodSHA = new Uint8Array(crypto.createHash('sha256').update(fileBytes).digest());

  const hostReasm = new FrameReassembler();
  let rpcCount = 0;
  function onHostRPC(frame) {
    const msg = hostReasm.push(frame);
    if (!msg || msg.type !== FrameType.REQ) return;
    rpcCount++;
    const req = JSON.parse(dec.decode(msg.payload));
    let meta;
    if (req.method === 'fs.download') {
      meta = { stream_id: 'good_1', filename: 'archive.tar', size: fileBytes.length, mime: 'application/x-tar' };
    } else if (req.method === 'fs.corrupt') {
      meta = { stream_id: 'bad_sha', filename: 'corrupt.bin', size: fileBytes.length };
    } else if (req.method === 'fs.truncated') {
      meta = { stream_id: 'trunc_1', filename: 'trunc.bin', size: fileBytes.length + 100 };
    } else if (req.method === 'log.tail') {
      meta = { stream_id: 'live_log', filename: 'app.log', size: 0 };
    }
    const resp = enc.encode(JSON.stringify(meta));
    for (const f of splitFrames(FrameType.RESP, false, msg.requestId, resp)) {
      rpcDC.onmessage?.({ data: f.buffer });
    }
  }

  async function pumpMockHostStream(label, dc) {
    if (label === 'stream:good_1' || label === 'stream:bad_sha' || label === 'stream:trunc_1') {
      for (let off = 0; off < fileBytes.length; off += MAX_STREAM_CHUNK_SIZE) {
        const slice = fileBytes.subarray(off, Math.min(off + MAX_STREAM_CHUNK_SIZE, fileBytes.length));
        const df = encodeStreamData(slice);
        assert.ok(df.byteLength <= MAX_FRAME_SIZE);
        dc.onmessage?.({ data: df.buffer });
        // Yield periodically so async disk consumer runs concurrently and emits WINDOW_UPDATE!
        if (off > 0 && off % (MAX_STREAM_CHUNK_SIZE * 10) === 0) {
          await new Promise((r) => setTimeout(r, 1));
        }
      }
      const sum = label === 'stream:bad_sha' ? new Uint8Array(32).fill(0xff) : goodSHA;
      dc.onmessage?.({ data: encodeStreamEOF(sum).buffer });
    } else if (label === 'stream:live_log') {
      for (let i = 0; i < 5; i++) {
        dc.onmessage?.({ data: encodeStreamData(enc.encode(`line-${i}\n`)).buffer });
      }
    }
  }

  const client = new P2PClient({
    signalUrl: 'ws://demo.example.com/_p2p/signal',
    WebSocketImpl: StreamMockWS,
    RTCPeerConnectionImpl: StreamMockPC,
  });
  await client.connect();

  // 1. Non-Chromium environment (no window.showSaveFilePicker) MUST throw ERR_UNSUPPORTED_BROWSER without fallback.
  delete globalThis.window;
  await assert.rejects(
    () => client.downloadStream({ method: 'fs.download', params: { path: '/archive.tar' } }),
    (err) => err instanceof P2PError && err.code === 'ERR_UNSUPPORTED_BROWSER'
  );
  assert.equal(rpcCount, 0, 'unsupported browser check must fail BEFORE sending any RPC');

  // 2. Real globalThis.window.showSaveFilePicker preserves Window WebIDL `this` receiver,
  // runs synchronously BEFORE RPC (preserving Chromium User Gesture), sends WINDOW_UPDATE, and coalesces writes!
  const writtenChunks = [];
  let closed = false;
  let aborted = false;
  let lastProgress = null;
  let pickerCalledBeforeRPC = false;

  globalThis.window = {
    async showSaveFilePicker({ suggestedName }) {
      assert.equal(this, globalThis.window, 'showSaveFilePicker must be invoked with window receiver');
      assert.equal(suggestedName, 'archive.tar');
      pickerCalledBeforeRPC = rpcCount === 0;
      return {
        async createWritable() {
          return {
            async write(chunk) {
              writtenChunks.push(Buffer.from(chunk));
            },
            async close() {
              closed = true;
            },
            async abort() {
              aborted = true;
            },
          };
        },
      };
    },
  };

  try {
    const res = await client.downloadStream({
      method: 'fs.download',
      params: { path: '/dir/archive.tar' },
      onProgress: (p) => {
        lastProgress = p;
      },
    });

    assert.equal(pickerCalledBeforeRPC, true, 'picker must fire in user-gesture frame prior to RPC');
    assert.equal(res.bytesWritten, fileBytes.length);
    assert.equal(closed, true);
    assert.equal(aborted, false);
    assert.ok(writtenChunks.length < 10, `expected coalesced writes (<10), got ${writtenChunks.length}`);
    assert.deepEqual(lastProgress, { receivedBytes: fileBytes.length, totalBytes: fileBytes.length });
    assert.equal(Buffer.compare(Buffer.concat(writtenChunks), fileBytes), 0);

    // Verify client sent WINDOW_UPDATE (0x04) credit replenishment back to Host!
    const goodDC = streamChannels.get('stream:good_1');
    const winFrames = goodDC.sentFrames.map((f) => parseStreamFrame(f)).filter((p) => p.type === StreamFrameType.WINDOW);
    assert.ok(winFrames.length >= 1, 'expected at least 1 WINDOW_UPDATE frame over >512KiB stream');
  } finally {
    delete globalThis.window;
  }

  // 3. Corrupted EOF SHA-256 calls writable.abort() so partial/corrupted files are never committed!
  let badAborted = false;
  await assert.rejects(
    () =>
      client.downloadStream({
        method: 'fs.corrupt',
        showSaveFilePicker: async () => ({
          async createWritable() {
            return {
              async write() {},
              async close() {},
              async abort() {
                badAborted = true;
              },
            };
          },
        }),
      }),
    { code: 'ERR_CHECKSUM_MISMATCH' }
  );
  assert.equal(badAborted, true);

  // 4. Truncated stream (actual bytes < declared meta.size) rejects with ERR_STREAM_TRUNCATED and aborts writable!
  let truncAborted = false;
  await assert.rejects(
    () =>
      client.downloadStream({
        method: 'fs.truncated',
        showSaveFilePicker: async () => ({
          async createWritable() {
            return {
              async write() {},
              async close() {},
              async abort() {
                truncAborted = true;
              },
            };
          },
        }),
      }),
    { code: 'ERR_STREAM_TRUNCATED' }
  );
  assert.equal(truncAborted, true);

  // 5. openReadStream async iterator + early break sends ABORT frame and closes DataChannel.
  const logStream = await client.openReadStream('log.tail', {});
  const receivedLines = [];
  for await (const chunk of logStream) {
    receivedLines.push(dec.decode(chunk));
    if (receivedLines.length === 2) {
      break; // Early exit must send ABORT frame to Host!
    }
  }
  assert.deepEqual(receivedLines, ['line-0\n', 'line-1\n']);
  const liveDC = streamChannels.get('stream:live_log');
  assert.equal(liveDC.closed, true);
  assert.equal(liveDC.sentFrames.length, 1);
  assert.equal(parseStreamFrame(liveDC.sentFrames[0]).type, StreamFrameType.ABORT);

  client.close();
});
