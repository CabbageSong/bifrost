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

export function parseRoomsJson(rawText) {
  let obj;
  try {
    obj = JSON.parse(rawText);
  } catch (err) {
    return { rooms: [], errors: [`JSON 语法错误: ${err.message}`] };
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { rooms: [], errors: ['rooms.json 顶层必须为 JSON 对象'] };
  }

  const rooms = [];
  const errors = [];
  const seenHosts = new Map();

  for (const [rawKey, rawVal] of Object.entries(obj)) {
    const idCheck = validateRoomId(rawKey);
    if (!idCheck.valid) {
      errors.push(`房间 "${rawKey}": ${idCheck.reason}`);
      continue;
    }
    const roomId = idCheck.roomId;

    if (typeof rawVal === 'string') {
      const hostId = rawVal.trim().toLowerCase();
      if (!isValidHostID(hostId)) {
        errors.push(`房间 "${roomId}": host_id 必须为 66 位压缩 P-256 公钥十六进制`);
        continue;
      }
      if (seenHosts.has(hostId)) {
        errors.push(`房间 "${roomId}": host_id 与 "${seenHosts.get(hostId)}" 重复`);
        continue;
      }
      seenHosts.set(hostId, roomId);
      rooms.push({ roomId, mode: 'flexible', hostId, staticDir: '', note: '' });
      continue;
    }

    if (!rawVal || typeof rawVal !== 'object' || Array.isArray(rawVal)) {
      errors.push(`房间 "${roomId}": 配置值必须为 host_id 字符串或对象`);
      continue;
    }

    const hostId = String(rawVal.host_id || '').trim().toLowerCase();
    const mode = String(rawVal.mode || '').trim().toLowerCase();
    const staticDir = String(rawVal.static_dir || '').trim();

    if (staticDir) {
      if (hostId || mode) {
        errors.push(`房间 "${roomId}": 配置 static_dir 时不能同时设置 host_id 或 mode`);
        continue;
      }
      rooms.push({ roomId, mode: 'static_dir', hostId: '', staticDir, note: '' });
      continue;
    }

    if (!isValidHostID(hostId)) {
      errors.push(`房间 "${roomId}": 缺少合法的 66 位 host_id`);
      continue;
    }
    if (mode !== '' && mode !== 'p2p' && mode !== 'static') {
      errors.push(`房间 "${roomId}": mode 仅支持 ""、"p2p" 或 "static"`);
      continue;
    }
    if (seenHosts.has(hostId)) {
      errors.push(`房间 "${roomId}": host_id 与 "${seenHosts.get(hostId)}" 重复`);
      continue;
    }
    seenHosts.set(hostId, roomId);
    rooms.push({
      roomId,
      mode: mode || 'flexible',
      hostId,
      staticDir: '',
      note: '',
    });
  }

  return { rooms, errors };
}

export function buildRoomsJsonObject(roomEntries) {
  const out = {};
  for (const r of roomEntries) {
    if (r.mode === 'static_dir') {
      out[r.roomId] = { static_dir: r.staticDir };
    } else if (r.mode === 'flexible') {
      out[r.roomId] = r.hostId;
    } else {
      out[r.roomId] = { host_id: r.hostId, mode: r.mode };
    }
  }
  return out;
}

export function parsePrometheusMetrics(text) {
  const metrics = {};
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^}]*\})?\s+([-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?)/.exec(line);
    if (match) {
      metrics[match[1]] = Number(match[2]);
    }
  }
  return metrics;
}
