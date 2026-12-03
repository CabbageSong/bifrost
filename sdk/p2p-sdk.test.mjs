import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FrameReassembler,
  FrameType,
  HIGH_WATER_MARK,
  MAX_CHUNK_PAYLOAD_SIZE,
  MAX_FRAME_SIZE,
  P2PClient,
  P2PError,
  sendFrameWithBackpressure,
  splitFrames,
} from './p2p-sdk.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

test('splitFrames and FrameReassembler enforce <=16KB frames and exact reassembly', () => {
  for (const size of [0, 1, MAX_CHUNK_PAYLOAD_SIZE, MAX_CHUNK_PAYLOAD_SIZE + 1, 90 * 1024]) {
    const payload = new Uint8Array(size);
    for (let i = 0; i < size; i++) payload[i] = i & 0xff;

    const frames = splitFrames(FrameType.RESP, true, 77, payload);
    const reassembler = new FrameReassembler();

    let result = null;
    frames.forEach((f, idx) => {
      assert.ok(f.byteLength <= MAX_FRAME_SIZE, `frame ${idx} exceeded 16KB`);
      const out = reassembler.push(f);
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
});

test('FrameReassembler rejects oversized, malformed, and flood frames', () => {
  const r = new FrameReassembler(64 * 1024, 2);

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
});

test('sendFrameWithBackpressure pauses at HighWaterMark until bufferedamountlow', async () => {
  const listeners = new Map();
  const fakeDC = {
    readyState: 'open',
    bufferedAmount: 0,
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

  let finished = false;
  const p = sendFrameWithBackpressure(fakeDC, new Uint8Array(HIGH_WATER_MARK + 10)).then(() => {
    finished = true;
  });

  await new Promise((r) => setTimeout(r, 20));
  assert.equal(finished, false, 'must stay paused while bufferedAmount >= HIGH_WATER_MARK');

  fakeDC.bufferedAmount = 32 * 1024;
  for (const fn of listeners.get('bufferedamountlow') || []) fn();

  await p;
  assert.equal(finished, true);
});

test('P2PClient connects (stripping TURN), handles Trickle ICE, RPC, >16KB binary, Push, and ICE failure', async () => {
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
              { urls: ['stun:stun.l.google.com:19302', 'turn:forbidden.relay:3478'] },
            ],
          }),
        });
      });
    }
    send(str) {
      const msg = JSON.parse(str);
      this.sent.push(msg);
      if (msg.type === 'offer') {
        // Send an early Trickle ICE candidate BEFORE answer to verify candidate buffering!
        this.onmessage?.({
          data: JSON.stringify({
            type: 'ice_candidate',
            candidate: { candidate: 'candidate:early 1 udp 1 127.0.0.1 9999 typ host' },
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
        const bin = new Uint8Array(45 * 1024); // 3 frames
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

  // JSON RPC
  const login = await client.rpc('auth.login', { user: 'admin', pass: 'secret' });
  assert.equal(login.token, 'tok_123');

  // Structured RPC Error
  await assert.rejects(() => client.rpc('fs.denied'), (err) => {
    assert.ok(err instanceof P2PError);
    assert.equal(err.code, 'UNAUTHORIZED');
    return true;
  });

  // >16KB Binary RPC
  const thumb = await client.rpc('img.thumb', { id: 1 });
  assert.ok(thumb instanceof Uint8Array);
  assert.equal(thumb.byteLength, 45 * 1024);
  assert.equal(thumb[40000], 0x5a);

  // Ping/Pong
  const pong = await client.ping('ping-body');
  assert.equal(dec.decode(pong), 'ping-body');

  // Server Push (>16KB)
  let pushed = null;
  client.onPush('sys.metrics', (data) => {
    pushed = data;
  });
  const bigPush = enc.encode(JSON.stringify({ event: 'sys.metrics', data: { blob: 'x'.repeat(25000) } }));
  for (const f of splitFrames(FrameType.PUSH, false, 0, bigPush)) {
    dcInstance.onmessage?.({ data: f.buffer });
  }
  assert.equal(pushed.blob.length, 25000);

  // Simulate ICE failure transitions client to 'failed'
  pcInstance.iceConnectionState = 'failed';
  pcInstance.oniceconnectionstatechange();
  assert.equal(client.state, 'failed');
});
