import { sha256Hex } from './portal-crypto.js';

export const MAX_BUNDLE_FILES = 4096;
export const MAX_COMPRESSED_BYTES = 50 * 1024 * 1024;
export const MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024;

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function normalizeBundlePath(rawPath) {
  const raw = String(rawPath || '');
  if (!raw || raw.includes('\\') || raw.startsWith('/')) {
    throw new Error(`非法文件路径: "${raw}"`);
  }
  const parts = raw.split('/');
  for (const seg of parts) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`非法路径段: "${raw}"`);
    }
  }
  const clean = parts.join('/');
  if (clean === '_p2p' || clean.startsWith('_p2p/')) {
    throw new Error(`禁止包含系统保留路径: "${clean}"`);
  }
  return clean;
}

export async function buildDeterministicZip(rawEntries) {
  if (!Array.isArray(rawEntries) || rawEntries.length === 0) {
    throw new Error('静态目录不能为空');
  }
  if (rawEntries.length > MAX_BUNDLE_FILES) {
    throw new Error(`文件总数超出上限 (${MAX_BUNDLE_FILES})`);
  }

  const encoder = new TextEncoder();
  const seen = new Set();
  const entries = [];
  let totalBytes = 0;
  let hasIndexHtml = false;

  for (const item of rawEntries) {
    const cleanPath = normalizeBundlePath(item.path);
    if (seen.has(cleanPath)) {
      throw new Error(`存在重复文件路径: "${cleanPath}"`);
    }
    seen.add(cleanPath);
    if (cleanPath === 'index.html') {
      hasIndexHtml = true;
    }
    const bytes = item.bytes instanceof Uint8Array
      ? item.bytes
      : typeof item.bytes === 'string'
        ? encoder.encode(item.bytes)
        : new Uint8Array(item.bytes || 0);
    totalBytes += bytes.length;
    if (totalBytes > MAX_UNCOMPRESSED_BYTES) {
      throw new Error(`未压缩总大小超过 200 MiB 上限`);
    }
    entries.push({
      path: cleanPath,
      nameBytes: encoder.encode(cleanPath),
      bytes,
      crc: crc32(bytes),
    });
  }

  if (!hasIndexHtml) {
    throw new Error('打包目录根目录必须包含 index.html');
  }

  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  let totalArchiveLen = 22; // End of Central Directory
  for (const e of entries) {
    totalArchiveLen += 30 + e.nameBytes.length + e.bytes.length; // Local File Header + payload
    totalArchiveLen += 46 + e.nameBytes.length; // Central Directory Header
  }
  if (totalArchiveLen > MAX_COMPRESSED_BYTES) {
    throw new Error('Zip 包总大小超出 50 MiB 上限');
  }

  const out = new Uint8Array(totalArchiveLen);
  const view = new DataView(out.buffer);
  let pos = 0;
  const offsets = [];

  for (const e of entries) {
    offsets.push(pos);
    // Local file header
    view.setUint32(pos, 0x04034b50, true);
    view.setUint16(pos + 4, 20, true); // Version needed
    view.setUint16(pos + 6, 0x0800, true); // UTF-8 filename flag
    view.setUint16(pos + 8, 0, true); // Compression method 0 = Store
    view.setUint16(pos + 10, 0, true); // DOS time
    view.setUint16(pos + 12, 0x0021, true); // DOS date 1980-01-01
    view.setUint32(pos + 14, e.crc, true);
    view.setUint32(pos + 18, e.bytes.length, true);
    view.setUint32(pos + 22, e.bytes.length, true);
    view.setUint16(pos + 26, e.nameBytes.length, true);
    view.setUint16(pos + 28, 0, true); // Extra field length
    out.set(e.nameBytes, pos + 30);
    pos += 30 + e.nameBytes.length;
    out.set(e.bytes, pos);
    pos += e.bytes.length;
  }

  const cdStart = pos;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    view.setUint32(pos, 0x02014b50, true);
    view.setUint16(pos + 4, (3 << 8) | 20, true); // Unix made-by + version 2.0
    view.setUint16(pos + 6, 20, true);
    view.setUint16(pos + 8, 0x0800, true); // UTF-8
    view.setUint16(pos + 10, 0, true); // Store
    view.setUint16(pos + 12, 0, true);
    view.setUint16(pos + 14, 0x0021, true);
    view.setUint32(pos + 16, e.crc, true);
    view.setUint32(pos + 20, e.bytes.length, true);
    view.setUint32(pos + 24, e.bytes.length, true);
    view.setUint16(pos + 28, e.nameBytes.length, true);
    view.setUint16(pos + 30, 0, true);
    view.setUint16(pos + 32, 0, true);
    view.setUint16(pos + 34, 0, true);
    view.setUint16(pos + 36, 0, true);
    view.setUint32(pos + 38, (0o100644 << 16) >>> 0, true); // Unix regular file 0644
    view.setUint32(pos + 42, offsets[i], true);
    out.set(e.nameBytes, pos + 46);
    pos += 46 + e.nameBytes.length;
  }

  const cdSize = pos - cdStart;
  view.setUint32(pos, 0x06054b50, true);
  view.setUint16(pos + 4, 0, true);
  view.setUint16(pos + 6, 0, true);
  view.setUint16(pos + 8, entries.length, true);
  view.setUint16(pos + 10, entries.length, true);
  view.setUint32(pos + 12, cdSize, true);
  view.setUint32(pos + 16, cdStart, true);
  view.setUint16(pos + 20, 0, true);

  const hash = await sha256Hex(out);
  return {
    zipBytes: out,
    sha256Hex: hash,
    fileCount: entries.length,
    totalBytes,
    zipSize: out.length,
  };
}

export function validateRoomId(raw) {
  const id = String(raw || '').trim().toLowerCase();
  if (!id || id.length > 63 || id.startsWith('-') || id.endsWith('-')) {
    return { valid: false, roomId: id, reason: 'room_id 需为 1-63 位且不能以 - 开头或结尾' };
  }
  if (!/^[a-z0-9-]+$/.test(id)) {
    return { valid: false, roomId: id, reason: 'room_id 仅允许小写字母、数字和连字符 (-)' };
  }
  return { valid: true, roomId: id, reason: '' };
}

export function isValidHostID(raw) {
  return /^(02|03)[0-9a-f]{64}$/.test(String(raw || '').trim().toLowerCase());
}

export function validateRoomMode(raw) {
  const mode = String(raw || '').trim().toLowerCase();
  if (mode !== '' && mode !== 'p2p' && mode !== 'static') {
    return { valid: false, mode, reason: 'mode 仅支持空值（不限制）、"p2p" 或 "static"' };
  }
  return { valid: true, mode, reason: '' };
}

export function deriveServerEndpoints(rawServer) {
  const trimmed = String(rawServer || '').trim().replace(/\/+$/, '');
  if (!trimmed) {
    throw new Error('请填写目标 Server URL');
  }
  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error(`非法的 Server URL: "${trimmed}"`);
  }
  if (!u.host) {
    throw new Error('Server URL 缺少主机名');
  }
  if (u.username || u.password || u.search || u.hash) {
    throw new Error('Server URL 不能包含认证信息、Query 参数或 Hash');
  }
  const proto = u.protocol.toLowerCase();
  if (proto !== 'http:' && proto !== 'https:') {
    throw new Error(`不支持的协议 "${u.protocol}"（仅支持 http:// 或 https://）`);
  }
  const httpBase = `${proto}//${u.host}${u.pathname === '/' ? '' : u.pathname}`;
  const wsProto = proto === 'http:' ? 'ws:' : 'wss:';
  const wsBase = `${wsProto}//${u.host}${u.pathname === '/' ? '' : u.pathname}`;
  return { httpBase, wsBase, hostname: u.hostname.toLowerCase(), port: u.port };
}

export function inferBaseDomainFromHost(hostname) {
  const host = String(hostname || '').toLowerCase().trim();
  const parts = host.split('.').filter(Boolean);
  if (parts.length >= 3 && host !== '127.0.0.1' && host !== 'localhost') {
    return parts.slice(1).join('.');
  }
  if (parts.length >= 2 && host !== '127.0.0.1' && host !== 'localhost' && !/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    return host;
  }
  return 'example.com';
}
