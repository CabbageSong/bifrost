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
  signAdminBind,
  signAdminList,
  signAdminUnbind,
  signRegistration,
} from './portal-crypto.js';
import {
  buildDeterministicZip,
  deriveServerEndpoints,
  inferBaseDomainFromHost,
  isValidHostID,
  validateRoomId,
  validateRoomMode,
} from './portal-zip.js';

const PORTAL_DIR = path.dirname(fileURLToPath(import.meta.url));

test('generateHostKeyPair, signRegistration, signAdminBind, signAdminUnbind, and signAdminList interop with Node crypto', async () => {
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

  const nodeKey = crypto.createPrivateKey(kp.sec1Pem);
  const nodePub = crypto.createPublicKey(nodeKey);
  const pubRaw = nodePub.export({ type: 'spki', format: 'der' });
  const point = pubRaw.subarray(pubRaw.length - 65);
  assert.equal(point[0], 0x04);
  const expectedPrefix = (point[64] & 1) === 0 ? '02' : '03';
  const expectedHostId = expectedPrefix + Buffer.from(point.subarray(1, 33)).toString('hex');
  assert.equal(kp.hostId, expectedHostId);

  // Verify signRegistration matches Go auth.VerifyRegistration format.
  const bundleSha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const ts = 1796540000;
  const sigB64Url = await signRegistration(parsedSec1.privateKey, bundleSha, ts);
  assert.ok(!sigB64Url.includes('='));
  assert.equal(
    crypto.verify('sha256', Buffer.from(`${bundleSha}|${ts}`, 'utf8'), nodePub, Buffer.from(fromBase64Url(sigB64Url))),
    true
  );

  // Verify signAdminBind matches Go auth.VerifyAdminBind canonical payload format.
  const hostId = '02' + 'ab'.repeat(32);
  const bindSig = await signAdminBind(parsedSec1.privateKey, 'Demo', hostId, 'Static', ts);
  assert.ok(!bindSig.includes('='));
  assert.equal(
    crypto.verify(
      'sha256',
      Buffer.from(`admin-bind|demo|${hostId}|static|${ts}`, 'utf8'),
      nodePub,
      Buffer.from(fromBase64Url(bindSig))
    ),
    true
  );

  // Verify signAdminUnbind matches Go auth.VerifyAdminUnbind canonical payload format.
  const unbindSig = await signAdminUnbind(parsedSec1.privateKey, 'Demo', ts);
  assert.ok(!unbindSig.includes('='));
  assert.equal(
    crypto.verify(
      'sha256',
      Buffer.from(`admin-unbind|demo|${ts}`, 'utf8'),
      nodePub,
      Buffer.from(fromBase64Url(unbindSig))
    ),
    true
  );

  // Verify signAdminList matches Go auth.VerifyAdminList canonical payload format.
  const listSig = await signAdminList(parsedSec1.privateKey, ts);
  assert.ok(!listSig.includes('='));
  assert.equal(
    crypto.verify(
      'sha256',
      Buffer.from(`admin-list|${ts}`, 'utf8'),
      nodePub,
      Buffer.from(fromBase64Url(listSig))
    ),
    true
  );
});

test('ieeeP1363ToDer adds leading sign byte cleanly when high bit is set', () => {
  const raw = new Uint8Array(64);
  raw[0] = 0x80;
  raw[31] = 0x01;
  raw[32] = 0x00;
  raw[33] = 0x7f;
  const der = ieeeP1363ToDer(raw);
  assert.equal(der[0], 0x30);
  assert.equal(der[2], 0x02);
  assert.equal(der[3], 33);
  assert.equal(der[4], 0x00);
  assert.equal(der[5], 0x80);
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
  assert.equal(a.zipBytes[0], 0x50);
  assert.equal(a.zipBytes[1], 0x4b);

  await assert.rejects(buildDeterministicZip([{ path: 'app.js', bytes: 'x' }]), /index\.html/);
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

test('room, mode, host_id, and server endpoint validators work accurately', () => {
  assert.equal(validateRoomId('Admin-01').roomId, 'admin-01');
  assert.equal(validateRoomId('-bad').valid, false);
  assert.equal(validateRoomId('bad_name').valid, false);

  assert.equal(validateRoomMode('').mode, '');
  assert.equal(validateRoomMode('P2P').mode, 'p2p');
  assert.equal(validateRoomMode('STATIC').mode, 'static');
  assert.equal(validateRoomMode('static_dir').valid, false);

  assert.equal(isValidHostID('02' + 'a'.repeat(64)), true);
  assert.equal(isValidHostID('04' + 'a'.repeat(64)), false);

  const ep1 = deriveServerEndpoints('https://admin.example.com:8443/');
  assert.equal(ep1.httpBase, 'https://admin.example.com:8443');
  assert.equal(ep1.wsBase, 'wss://admin.example.com:8443');
  assert.equal(inferBaseDomainFromHost(ep1.hostname), 'example.com');

  const ep2 = deriveServerEndpoints('http://127.0.0.1:8080');
  assert.equal(ep2.httpBase, 'http://127.0.0.1:8080');
  assert.equal(ep2.wsBase, 'ws://127.0.0.1:8080');
  assert.equal(inferBaseDomainFromHost(ep2.hostname), 'example.com');

  assert.throws(() => deriveServerEndpoints('https://user:pass@example.com'));
  assert.throws(() => deriveServerEndpoints('ftp://example.com'));
});

test('admin-portal is self-contained and removes legacy rooms.json, metrics, and room enumeration', async () => {
  const html = await fs.readFile(path.join(PORTAL_DIR, 'index.html'), 'utf8');
  const appJs = await fs.readFile(path.join(PORTAL_DIR, 'app.js'), 'utf8');
  assert.ok(!/https?:\/\/cdn/i.test(html));
  assert.ok(html.includes('./styles.css'));
  assert.ok(html.includes('./app.js'));

  for (const forbidden of ['rooms.json', '_p2p/metrics', 'static_dir', 'overviewRoomsPreview', 'roomsList']) {
    assert.ok(!html.includes(forbidden), `index.html should not contain ${forbidden}`);
    assert.ok(!appJs.includes(forbidden), `app.js should not contain ${forbidden}`);
  }
});
