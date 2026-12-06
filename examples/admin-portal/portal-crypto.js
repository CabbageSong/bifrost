const P256_OID = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);

function getCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error('WebCrypto 不可用，请在 HTTPS 或 localhost 安全上下文下使用。');
  }
  return c;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function toBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(str) {
  const b64 = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (b64.length % 4)) % 4;
  const padded = b64 + '='.repeat(padLen);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToBase64Lines(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  const b64 = btoa(bin);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return lines.join('\n');
}

function base64ToBytes(b64) {
  const cleaned = b64.replace(/\s+/g, '');
  const bin = atob(cleaned);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function formatPem(label, derBytes) {
  return `-----BEGIN ${label}-----\n${bytesToBase64Lines(derBytes)}\n-----END ${label}-----\n`;
}

function parsePemBlock(pemText) {
  const match = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/.exec(String(pemText || ''));
  if (!match) {
    throw new Error('无效的 PEM 格式私钥（未找到 BEGIN/END 区块）');
  }
  return {
    label: match[1].trim(),
    der: base64ToBytes(match[2]),
  };
}

function readDerTLV(buf, offset) {
  if (offset >= buf.length) {
    throw new Error('ASN.1 DER 数据截断');
  }
  const tag = buf[offset++];
  if (offset >= buf.length) {
    throw new Error('ASN.1 DER 长度截断');
  }
  let len = buf[offset++];
  if ((len & 0x80) !== 0) {
    const octets = len & 0x7f;
    if (octets === 0 || octets > 4 || offset + octets > buf.length) {
      throw new Error('无效的 ASN.1 DER 长度编码');
    }
    len = 0;
    for (let i = 0; i < octets; i++) {
      len = (len << 8) | buf[offset++];
    }
  }
  if (offset + len > buf.length) {
    throw new Error('ASN.1 DER 内容越界');
  }
  return {
    tag,
    value: buf.subarray(offset, offset + len),
    next: offset + len,
  };
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function leftPad32(bytes, name) {
  let start = 0;
  while (start < bytes.length - 32 && bytes[start] === 0) {
    start++;
  }
  const trimmed = bytes.subarray(start);
  if (trimmed.length > 32) {
    throw new Error(`${name} 长度超过 32 字节`);
  }
  const out = new Uint8Array(32);
  out.set(trimmed, 32 - trimmed.length);
  return out;
}

function sec1DerToJwk(derBytes) {
  const seq = readDerTLV(derBytes, 0);
  if (seq.tag !== 0x30 || seq.next !== derBytes.length) {
    throw new Error('SEC1 私钥必须为完整的 ASN.1 SEQUENCE');
  }
  const body = seq.value;
  let pos = 0;

  const ver = readDerTLV(body, pos);
  if (ver.tag !== 0x02 || ver.value.length !== 1 || ver.value[0] !== 1) {
    throw new Error('不支持的 SEC1 ECPrivateKey 版本');
  }
  pos = ver.next;

  const privTlv = readDerTLV(body, pos);
  if (privTlv.tag !== 0x04) {
    throw new Error('SEC1 私钥缺少 OCTET STRING');
  }
  const dBytes = leftPad32(privTlv.value, 'EC private scalar');
  pos = privTlv.next;

  let pubBitString = null;
  while (pos < body.length) {
    const field = readDerTLV(body, pos);
    pos = field.next;
    if (field.tag === 0xa0) {
      const oid = readDerTLV(field.value, 0);
      if (oid.tag !== 0x06 || !bytesEqual(oid.value, P256_OID)) {
        throw new Error('仅支持 P-256 (prime256v1 / secp256r1) 曲线私钥');
      }
    } else if (field.tag === 0xa1) {
      const bs = readDerTLV(field.value, 0);
      if (bs.tag !== 0x03) {
        throw new Error('SEC1 公钥字段不是 BIT STRING');
      }
      pubBitString = bs.value;
    }
  }

  if (!pubBitString || pubBitString.length !== 66 || pubBitString[0] !== 0x00 || pubBitString[1] !== 0x04) {
    throw new Error('SEC1 私钥缺少未压缩 P-256 公钥坐标');
  }

  const xBytes = pubBitString.subarray(2, 34);
  const yBytes = pubBitString.subarray(34, 66);
  return {
    jwk: {
      kty: 'EC',
      crv: 'P-256',
      d: toBase64Url(dBytes),
      x: toBase64Url(xBytes),
      y: toBase64Url(yBytes),
      ext: true,
    },
    xBytes,
    yBytes,
  };
}

export function jwkToSec1Der(jwk) {
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.d || !jwk.x || !jwk.y) {
    throw new Error('无效的 P-256 JWK');
  }
  const d32 = leftPad32(fromBase64Url(jwk.d), 'd');
  const x32 = leftPad32(fromBase64Url(jwk.x), 'x');
  const y32 = leftPad32(fromBase64Url(jwk.y), 'y');

  // SEC1 ECPrivateKey for P-256 with fixed field sizes is always 121 bytes:
  // 30 77 | 02 01 01 | 04 20 <d32> | a0 0a 06 08 <OID> | a1 44 03 42 00 04 <x32> <y32>
  const out = new Uint8Array(121);
  let p = 0;
  out.set([0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20], p);
  p += 7;
  out.set(d32, p);
  p += 32;
  out.set([0xa0, 0x0a, 0x06, 0x08], p);
  p += 4;
  out.set(P256_OID, p);
  p += P256_OID.length;
  out.set([0xa1, 0x44, 0x03, 0x42, 0x00, 0x04], p);
  p += 6;
  out.set(x32, p);
  p += 32;
  out.set(y32, p);
  return out;
}

export function encodeCompressedHostID(xBytes, yBytes) {
  const x32 = leftPad32(xBytes, 'x');
  const y32 = leftPad32(yBytes, 'y');
  const out = new Uint8Array(33);
  out[0] = (y32[31] & 1) === 0 ? 0x02 : 0x03;
  out.set(x32, 1);
  return bytesToHex(out);
}

export function ieeeP1363ToDer(sigBytes) {
  const raw = sigBytes instanceof Uint8Array ? sigBytes : new Uint8Array(sigBytes);
  if (raw.length !== 64) {
    throw new Error(`预期 64 字节 P-256 P1363 签名，实际收到 ${raw.length} 字节`);
  }
  const rInt = encodeDerInteger(raw.subarray(0, 32));
  const sInt = encodeDerInteger(raw.subarray(32, 64));
  const der = new Uint8Array(2 + rInt.length + sInt.length);
  der[0] = 0x30;
  der[1] = rInt.length + sInt.length;
  der.set(rInt, 2);
  der.set(sInt, 2 + rInt.length);
  return der;
}

function encodeDerInteger(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) {
    i++;
  }
  const trimmed = bytes.subarray(i);
  const needPad = (trimmed[0] & 0x80) !== 0;
  const out = new Uint8Array(2 + trimmed.length + (needPad ? 1 : 0));
  out[0] = 0x02;
  out[1] = trimmed.length + (needPad ? 1 : 0);
  if (needPad) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

export async function sha256Hex(bytes) {
  const subtle = getCrypto().subtle;
  const input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await subtle.digest('SHA-256', input);
  return bytesToHex(new Uint8Array(digest));
}

export async function generateHostKeyPair() {
  const subtle = getCrypto().subtle;
  const kp = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const jwk = await subtle.exportKey('jwk', kp.privateKey);
  const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
  const sec1 = jwkToSec1Der(jwk);
  const xBytes = leftPad32(fromBase64Url(jwk.x), 'x');
  const yBytes = leftPad32(fromBase64Url(jwk.y), 'y');
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    hostId: encodeCompressedHostID(xBytes, yBytes),
    sec1Pem: formatPem('EC PRIVATE KEY', sec1),
    pkcs8Pem: formatPem('PRIVATE KEY', pkcs8),
  };
}

export async function parsePrivateKeyPEM(pemText) {
  const subtle = getCrypto().subtle;
  const { label, der } = parsePemBlock(pemText);

  if (label === 'EC PRIVATE KEY') {
    const { jwk, xBytes, yBytes } = sec1DerToJwk(der);
    const privateKey = await subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign']
    );
    const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', privateKey));
    return {
      privateKey,
      hostId: encodeCompressedHostID(xBytes, yBytes),
      format: 'SEC1',
      sec1Pem: formatPem('EC PRIVATE KEY', der),
      pkcs8Pem: formatPem('PRIVATE KEY', pkcs8),
    };
  }

  if (label === 'PRIVATE KEY') {
    const privateKey = await subtle.importKey(
      'pkcs8',
      der,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign']
    );
    const jwk = await subtle.exportKey('jwk', privateKey);
    const xBytes = leftPad32(fromBase64Url(jwk.x), 'x');
    const yBytes = leftPad32(fromBase64Url(jwk.y), 'y');
    return {
      privateKey,
      hostId: encodeCompressedHostID(xBytes, yBytes),
      format: 'PKCS8',
      sec1Pem: formatPem('EC PRIVATE KEY', jwkToSec1Der(jwk)),
      pkcs8Pem: formatPem('PRIVATE KEY', der),
    };
  }

  throw new Error(`不支持的私钥类型 "${label}"（需要 EC PRIVATE KEY 或 PRIVATE KEY）`);
}

async function signTextPayload(privateKey, payloadText) {
  const subtle = getCrypto().subtle;
  const payload = new TextEncoder().encode(payloadText);
  const p1363Sig = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    payload
  );
  return toBase64Url(ieeeP1363ToDer(new Uint8Array(p1363Sig)));
}

export async function signRegistration(privateKey, bundleSha256, timestampSec) {
  return signTextPayload(privateKey, `${bundleSha256}|${String(timestampSec)}`);
}

export async function signAdminBind(privateKey, roomId, hostId, mode, timestampSec) {
  const r = String(roomId || '').trim().toLowerCase();
  const h = String(hostId || '').trim().toLowerCase();
  const m = String(mode || '').trim().toLowerCase();
  return signTextPayload(privateKey, `admin-bind|${r}|${h}|${m}|${String(timestampSec)}`);
}

export async function signAdminUnbind(privateKey, roomId, timestampSec) {
  const r = String(roomId || '').trim().toLowerCase();
  return signTextPayload(privateKey, `admin-unbind|${r}|${String(timestampSec)}`);
}

export async function signAdminList(privateKey, timestampSec) {
  return signTextPayload(privateKey, `admin-list|${String(timestampSec)}`);
}
