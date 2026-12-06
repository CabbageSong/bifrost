import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  fromBase64Url,
  generateHostKeyPair,
  ieeeP1363ToDer,
  parsePrivateKeyPEM,
  signRegistration,
} from './portal-crypto.js';
import {
  buildDeterministicZip,
  buildRoomsJsonObject,
  parsePrometheusMetrics,
  parseRoomsJson,
  validateRoomId,
} from './portal-zip.js';

const PORTAL_DIR = path.dirname(fileURLToPath(import.meta.url));

test('generateHostKeyPair and parsePrivateKeyPEM interop with Node crypto SEC1 & PKCS8', async () => {
  const kp = await generateHostKeyPair();
  assert.match(kp.hostId, /^(02|03)[0-9a-f]{64}$/);
  assert.match(kp.sec1Pem, /^-----BEGIN EC PRIVATE KEY-----/);
  assert.match(kp.pkcs8Pem, /^-----BEGIN PRIVATE KEY-----/);

  const parsedSec1 = await parsePrivateKeyPEM(kp.sec1Pem);
  assert.equal(parsedSec1.format, 'SEC1');
  assert.equal(parsedSec1.hostId, kp.hostId);

  const parsedPkcs8 = await parsePrivateKeyPEM(kp.pkcs8Pem);
  assert.equal(parsedPkcs8.format, 'PKCS8');
  assert.equal(parsedPkcs8.hostId, kp.hostId);

  // Verify Node native crypto accepts the generated SEC1 PEM and derives identical compressed point.
  const nodeKey = crypto.createPrivateKey(kp.sec1Pem);
  const pubRaw = crypto.createPublicKey(nodeKey).export({ type: 'spki', format: 'der' });
  // Uncompressed P-256 point starts after 26-byte SPKI header (04 || x || y).
  const point = pubRaw.subarray(pubRaw.length - 65);
  assert.equal(point[0], 0x04);
  const expectedPrefix = (point[64] & 1) === 0 ? '02' : '03';
  const expectedHostId = expectedPrefix + Buffer.from(point.subarray(1, 33)).toString('hex');
  assert.equal(kp.hostId, expectedHostId);

  // Verify signRegistration produces valid ASN.1 DER unpadded base64url accepted by Node crypto.verify.
  const bundleSha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const ts = 1796540000;
  const sigB64Url = await signRegistration(parsedSec1.privateKey, bundleSha, ts);
  assert.ok(!sigB64Url.includes('='));
  const derSig = Buffer.from(fromBase64Url(sigB64Url));
  const ok = crypto.verify(
    'sha256',
    Buffer.from(`${bundleSha}|${ts}`, 'utf8'),
    crypto.createPublicKey(nodeKey),
    derSig
  );
  assert.equal(ok, true);
});

test('ieeeP1363ToDer adds leading sign byte cleanly when high bit is set', () => {
  const raw = new Uint8Array(64);
  raw[0] = 0x80; // MSB set -> INTEGER requires 0x00 prefix
  raw[31] = 0x01;
  raw[32] = 0x00;
  raw[33] = 0x7f; // leading zero trimmed cleanly
  const der = ieeeP1363ToDer(raw);
  assert.equal(der[0], 0x30);
  // First INTEGER: tag=0x02, len=33, first=0x00, second=0x80
  assert.equal(der[2], 0x02);
  assert.equal(der[3], 33);
  assert.equal(der[4], 0x00);
  assert.equal(der[5], 0x80);
  // Second INTEGER: tag=0x02, len=31, first=0x7f
  const sOffset = 4 + 33;
  assert.equal(der[sOffset], 0x02);
  assert.equal(der[sOffset + 1], 31);
  assert.equal(der[sOffset + 2], 0x7f);
});

test('buildDeterministicZip builds deterministic archive and enforces safety checks', async () => {
  const a = await buildDeterministicZip([
    { path: 'sub/app.js', bytes: 'console.log(1);' },
    { path: 'index.html', bytes: '<!doctype html><h1>Hi</h1>' },
  ]);
  const b = await buildDeterministicZip([
    { path: 'index.html', bytes: '<!doctype html><h1>Hi</h1>' },
    { path: 'sub/app.js', bytes: 'console.log(1);' },
  ]);
  assert.equal(a.sha256Hex, b.sha256Hex);
  assert.equal(a.fileCount, 2);
  assert.match(a.sha256Hex, /^[0-9a-f]{64}$/);
  // ZIP local header signature PK\x03\x04 + EOCD PK\x05\x06 at tail
  assert.equal(a.zipBytes[0], 0x50);
  assert.equal(a.zipBytes[1], 0x4b);
  assert.equal(a.zipBytes[2], 0x03);
  assert.equal(a.zipBytes[3], 0x04);

  await assert.rejects(
    buildDeterministicZip([{ path: 'app.js', bytes: 'x' }]),
    /index\.html/
  );
  await assert.rejects(
    buildDeterministicZip([
      { path: 'index.html', bytes: 'x' },
      { path: '_p2p/secret.json', bytes: 'y' },
    ]),
    /_p2p/
  );
  await assert.rejects(
    buildDeterministicZip([
      { path: 'index.html', bytes: 'x' },
      { path: '../escape.txt', bytes: 'y' },
    ]),
    /非法/
  );
});

test('parseRoomsJson, validateRoomId, and parsePrometheusMetrics work accurately', () => {
  assert.equal(validateRoomId('Admin-01').roomId, 'admin-01');
  assert.equal(validateRoomId('-bad').valid, false);
  assert.equal(validateRoomId('bad_name').valid, false);

  const validHost = '02' + 'a'.repeat(64);
  const validHost2 = '03' + 'b'.repeat(64);
  const parsed = parseRoomsJson(JSON.stringify({
    hello: validHost,
    admin: { host_id: validHost2, mode: 'static' },
    docs: { static_dir: '/var/www/docs' },
  }));
  assert.equal(parsed.errors.length, 0);
  assert.equal(parsed.rooms.length, 3);
  const roundTrip = buildRoomsJsonObject(parsed.rooms);
  assert.equal(roundTrip.hello, validHost);
  assert.deepEqual(roundTrip.admin, { host_id: validHost2, mode: 'static' });
  assert.deepEqual(roundTrip.docs, { static_dir: '/var/www/docs' });

  const bad = parseRoomsJson(JSON.stringify({
    dup1: validHost,
    dup2: validHost,
    conflict: { host_id: validHost2, static_dir: '/tmp/x' },
  }));
  assert.ok(bad.errors.length >= 2);

  const m = parsePrometheusMetrics(`# HELP p2pweb_bound_rooms desc\n# TYPE p2pweb_bound_rooms gauge\np2pweb_bound_rooms 4\np2pweb_static_rooms 2\n`);
  assert.equal(m.p2pweb_bound_rooms, 4);
  assert.equal(m.p2pweb_static_rooms, 2);
});

test('admin-portal directory contains self-contained assets without external CDN links', async () => {
  const html = await fs.readFile(path.join(PORTAL_DIR, 'index.html'), 'utf8');
  assert.ok(!/https?:\/\/cdn/i.test(html));
  assert.ok(html.includes('./styles.css'));
  assert.ok(html.includes('./app.js'));
});
