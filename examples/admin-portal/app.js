import {
  generateHostKeyPair,
  parsePrivateKeyPEM,
  signRegistration,
} from './portal-crypto.js';
import {
  buildDeterministicZip,
  buildRoomsJsonObject,
  isValidHostID,
  parsePrometheusMetrics,
  parseRoomsJson,
  validateRoomId,
} from './portal-zip.js';

const STORAGE_ROOMS_KEY = 'p2p_web_admin_rooms_v1';
const STORAGE_DOMAIN_KEY = 'p2p_web_admin_base_domain_v1';
const STORAGE_TOKEN_PERSIST_KEY = 'p2p_web_admin_metrics_token_v1';
const SESSION_TOKEN_KEY = 'p2p_web_admin_metrics_token_session_v1';

const TAB_PATHS = {
  overview: '/',
  rooms: '/rooms',
  publish: '/publish',
  keys: '/keys',
};

const DEFAULT_INLINE_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>静态 Room 应用</title>
</head>
<body style="font-family: system-ui, sans-serif; max-width: 720px; margin: 40px auto; padding: 0 16px;">
  <h1>纯静态 Room 已上线</h1>
  <p>该页面通过 p2p-web 管理控制台直接打包、签名并持久化发布，无需后台保活。</p>
</body>
</html>
`;

const state = {
  baseDomain: '',
  rooms: [],
  activePublishKey: null,
  selectedDirEntries: [],
  lastGeneratedKey: null,
  autoRefreshTimer: null,
};

const $ = (id) => document.getElementById(id);

function inferBaseDomain(hostname) {
  const host = String(hostname || '').toLowerCase().trim();
  const saved = localStorage.getItem(STORAGE_DOMAIN_KEY);
  if (saved) return saved;
  const parts = host.split('.').filter(Boolean);
  if (parts.length >= 2 && host !== '127.0.0.1' && host !== 'localhost') {
    return parts.slice(1).join('.');
  }
  return 'phenix.my';
}

function getCurrentRoomId(baseDomain) {
  const host = String(window.location.hostname || '').toLowerCase();
  const suffix = '.' + baseDomain.toLowerCase();
  if (host.endsWith(suffix)) {
    const sub = host.slice(0, -suffix.length);
    if (sub && !sub.includes('.')) return sub;
  }
  return 'admin';
}

function buildRoomURL(roomId) {
  const proto = window.location.protocol === 'http:' ? 'http:' : 'https:';
  const port = window.location.port ? `:${window.location.port}` : '';
  return `${proto}//${roomId}.${state.baseDomain}${port}/`;
}

function loadRooms() {
  try {
    const raw = localStorage.getItem(STORAGE_ROOMS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {
    // Fall back to defaults below.
  }
  const currentId = getCurrentRoomId(state.baseDomain);
  return [
    { roomId: currentId, mode: 'static', hostId: '', staticDir: '', note: '管理控制台（当前 Room）' },
    { roomId: 'hello', mode: 'p2p', hostId: '', staticDir: '', note: 'WebRTC P2P Ping 示例' },
    { roomId: 'files', mode: 'p2p', hostId: '', staticDir: '', note: 'P2P 文件浏览器与流式下载' },
    { roomId: 'local', mode: 'static', hostId: '', staticDir: '', note: '纯本地静态工具示例' },
  ];
}

function persistRooms() {
  localStorage.setItem(STORAGE_ROOMS_KEY, JSON.stringify(state.rooms));
}

function setNotice(el, message, type = '') {
  if (!message) {
    el.hidden = true;
    el.textContent = '';
    el.className = 'notice';
    return;
  }
  el.hidden = false;
  el.textContent = message;
  el.className = type ? `notice ${type}` : 'notice';
}

function switchTab(tabName, pushHistory = true) {
  const validTab = TAB_PATHS[tabName] ? tabName : 'overview';
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === validTab);
  });
  document.querySelectorAll('.panel').forEach((p) => {
    p.classList.toggle('active', p.id === `panel-${validTab}`);
  });
  if (pushHistory && window.location.pathname !== TAB_PATHS[validTab]) {
    try {
      window.history.pushState(null, '', TAB_PATHS[validTab]);
    } catch {
      // Ignore if running under restricted file:// test environments.
    }
  }
}

function syncTabFromPath() {
  const p = window.location.pathname;
  if (p === '/rooms') switchTab('rooms', false);
  else if (p === '/publish') switchTab('publish', false);
  else if (p === '/keys') switchTab('keys', false);
  else switchTab('overview', false);
}

function createRoomCardElement(room, allowManage) {
  const card = document.createElement('div');
  card.className = 'room-card';

  const head = document.createElement('div');
  head.className = 'room-head';

  const domainEl = document.createElement('div');
  domainEl.className = 'room-domain';
  domainEl.textContent = `${room.roomId}.${state.baseDomain}`;

  const badge = document.createElement('span');
  const modeClass = room.mode === 'p2p' ? 'accent' : (room.mode === 'static' || room.mode === 'static_dir') ? 'ok' : 'warn';
  badge.className = `pill ${modeClass}`;
  badge.textContent = room.mode === 'static_dir'
    ? 'static_dir'
    : room.mode === 'static'
      ? 'static · 无保活'
      : room.mode === 'p2p'
        ? 'p2p'
        : 'flexible';

  head.append(domainEl, badge);
  card.appendChild(head);

  if (room.note) {
    const noteEl = document.createElement('div');
    noteEl.className = 'muted';
    noteEl.textContent = room.note;
    card.appendChild(noteEl);
  }

  const metaEl = document.createElement('div');
  metaEl.className = 'mono muted';
  if (room.mode === 'static_dir') {
    metaEl.textContent = `dir: ${room.staticDir}`;
  } else if (room.hostId) {
    metaEl.textContent = `host_id: ${room.hostId.slice(0, 18)}...${room.hostId.slice(-8)}`;
  } else {
    metaEl.textContent = '仅书签入口（未导入 host_id）';
  }
  card.appendChild(metaEl);

  const actions = document.createElement('div');
  actions.className = 'row';
  actions.style.marginTop = '6px';

  const openLink = document.createElement('a');
  openLink.className = 'btn';
  openLink.href = buildRoomURL(room.roomId);
  openLink.target = '_blank';
  openLink.rel = 'noopener noreferrer';
  openLink.textContent = room.roomId === getCurrentRoomId(state.baseDomain) ? '当前控制台' : '打开入口 ↗';
  actions.appendChild(openLink);

  if (allowManage) {
    const editBtn = document.createElement('button');
    editBtn.className = 'btn secondary';
    editBtn.textContent = '编辑';
    editBtn.addEventListener('click', () => fillRoomForm(room));
    actions.appendChild(editBtn);

    const delBtn = document.createElement('button');
    delBtn.className = 'btn danger';
    delBtn.textContent = '删除';
    delBtn.addEventListener('click', () => {
      state.rooms = state.rooms.filter((item) => item.roomId !== room.roomId);
      persistRooms();
      renderRooms();
    });
    actions.appendChild(delBtn);
  }

  card.appendChild(actions);
  return card;
}

function renderRooms() {
  const preview = $('overviewRoomsPreview');
  const full = $('roomsList');
  preview.replaceChildren();
  full.replaceChildren();

  if (state.rooms.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = '尚未配置任何 Room。可在下方添加或导入 rooms.json。';
    full.appendChild(empty);
  }

  for (const room of state.rooms) {
    preview.appendChild(createRoomCardElement(room, false));
    full.appendChild(createRoomCardElement(room, true));
  }

  // Exportable rooms.json includes only valid bindings (with hostId or staticDir).
  const validForExport = state.rooms.filter(
    (r) => (r.mode === 'static_dir' && r.staticDir) || isValidHostID(r.hostId)
  );
  const obj = buildRoomsJsonObject(validForExport);
  $('roomsJsonEditor').value = JSON.stringify(obj, null, 2);

  renderCliGuide(validForExport);
}

function renderCliGuide(validRooms) {
  const lines = [
    `# 1. 启动公网 Server`,
    `./bin/server -listen 127.0.0.1:10000 -base-domain ${state.baseDomain} -rooms ./rooms.json -cache-dir ./data/bundles`,
    '',
  ];
  for (const r of validRooms) {
    if (r.mode === 'static_dir') {
      lines.push(`# Room "${r.roomId}" 直接由 Server 托管本地目录 ${r.staticDir}（无需 Host CLI）`);
    } else if (r.mode === 'static') {
      lines.push(`# Room "${r.roomId}" 一次性发布静态包（无需保活）:`);
      lines.push(`./bin/host publish -key ./data/${r.roomId}.key -server https://signal.${state.baseDomain} -web-dir ./dist-${r.roomId}`);
    } else {
      lines.push(`# Room "${r.roomId}" 启动 P2P Host 守护进程:`);
      lines.push(`./bin/host run -key ./data/${r.roomId}.key -server https://signal.${state.baseDomain} -web-dir ./web-${r.roomId}`);
    }
  }
  if (validRooms.length === 0) {
    lines.push('# 提示：在左侧添加带 host_id 或 static_dir 的房间后，此处将自动生成部署配置与启动命令。');
  }
  $('cliGuidePre').textContent = lines.join('\n');
}

function fillRoomForm(room) {
  $('newRoomId').value = room.roomId;
  $('newRoomMode').value = room.mode;
  $('newRoomHostId').value = room.hostId || '';
  $('newRoomStaticDir').value = room.staticDir || '';
  $('newRoomNote').value = room.note || '';
  updateRoomModeInputs();
  switchTab('rooms');
}

function updateRoomModeInputs() {
  const isDir = $('newRoomMode').value === 'static_dir';
  $('newRoomHostWrap').hidden = isDir;
  $('newRoomDirWrap').hidden = !isDir;
}

async function refreshHealthAndMetrics() {
  const badge = $('healthBadge');
  const detail = $('healthDetailText');
  const t0 = performance.now();

  try {
    const res = await fetch('/_p2p/health', { cache: 'no-store' });
    const latency = Math.round(performance.now() - t0);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = await res.json();
    badge.className = 'pill ok';
    badge.textContent = `Server OK · ${latency}ms`;
    detail.textContent = `健康检查 ${body.status || 'ok'}（RTT ${latency} ms）`;
  } catch (err) {
    badge.className = 'pill err';
    badge.textContent = 'Server 不可达';
    detail.textContent = `/_p2p/health 请求失败: ${err.message}`;
  }

  const token = $('metricsTokenInput').value.trim();
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  const statusBox = $('metricsStatusBox');

  try {
    const res = await fetch('/_p2p/metrics', { headers, cache: 'no-store' });
    const text = await res.text();
    if (!res.ok) {
      $('rawMetricsPre').textContent = text || `HTTP ${res.status}`;
      setNotice(
        statusBox,
        res.status === 401 || res.status === 403
          ? `未获权访问 /_p2p/metrics (HTTP ${res.status})：Server 启用了 -metrics-token 保护或拒绝非 loopback 访问，请在上方填入正确的 Bearer Token。`
          : `拉取 /_p2p/metrics 失败: HTTP ${res.status}`,
        'err'
      );
      return;
    }

    const m = parsePrometheusMetrics(text);
    const valOrDash = (key) => (Number.isFinite(m[key]) ? String(m[key]) : '-');
    $('mBoundRooms').textContent = valOrDash('p2pweb_bound_rooms');
    $('mOnlineRooms').textContent = valOrDash('p2pweb_online_rooms');
    $('mStaticRooms').textContent = valOrDash('p2pweb_static_rooms');
    $('mSigClients').textContent = valOrDash('p2pweb_signaling_clients');
    $('mStaticReqs').textContent = valOrDash('p2pweb_http_static_requests_total');
    $('mHostRegs').textContent = valOrDash('p2pweb_host_registrations_total');
    $('mUploads').textContent = valOrDash('p2pweb_bundle_uploads_total');
    $('mRateLimited').textContent = valOrDash('p2pweb_rate_limited_total');
    $('rawMetricsPre').textContent = text;
    setNotice(statusBox, `指标刷新成功（共解析 ${Object.keys(m).length} 项）`, 'ok');
  } catch (err) {
    setNotice(statusBox, `读取 /_p2p/metrics 异常: ${err.message}`, 'err');
  }
}

function saveTokenPreference() {
  const token = $('metricsTokenInput').value;
  sessionStorage.setItem(SESSION_TOKEN_KEY, token);
  if ($('rememberTokenChk').checked) {
    localStorage.setItem(STORAGE_TOKEN_PERSIST_KEY, token);
  } else {
    localStorage.removeItem(STORAGE_TOKEN_PERSIST_KEY);
  }
}

function appendPublishLog(line) {
  const pre = $('publishLogPre');
  const ts = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  pre.textContent += (pre.textContent === '等待操作...' ? '' : '\n') + `[${ts}] ${line}`;
  pre.scrollTop = pre.scrollHeight;
}

async function loadPublishKeyFromText(pemText) {
  const notice = $('publishKeyNotice');
  try {
    const parsed = await parsePrivateKeyPEM(pemText);
    state.activePublishKey = parsed;
    setNotice(notice, `密钥就绪 (${parsed.format}) · host_id = ${parsed.hostId}`, 'ok');
  } catch (err) {
    state.activePublishKey = null;
    setNotice(notice, err.message, 'err');
  }
}

async function handlePackAndPublish() {
  const btn = $('packAndPublishBtn');
  const resultNotice = $('publishResultNotice');
  $('publishLogPre').textContent = '准备打包静态资源...';
  setNotice(resultNotice, '');

  if (!state.activePublishKey) {
    setNotice(resultNotice, '请先加载并解析房间私钥 PEM（或前往“P-256 密钥工坊”生成）', 'err');
    return;
  }

  let rawEntries = [];
  if ($('publishSourceSelect').value === 'dir') {
    if (state.selectedDirEntries.length === 0) {
      setNotice(resultNotice, '请先选择包含 index.html 的前端静态目录', 'err');
      return;
    }
    rawEntries = state.selectedDirEntries;
  } else {
    const html = $('publishInlineHtml').value;
    if (!html.trim()) {
      setNotice(resultNotice, '在线 HTML 内容不能为空', 'err');
      return;
    }
    rawEntries = [{ path: 'index.html', bytes: new TextEncoder().encode(html) }];
  }

  btn.disabled = true;
  try {
    const packed = await buildDeterministicZip(rawEntries);
    $('publishBundleInfo').textContent = `${packed.fileCount} 文件 · ${packed.zipSize} bytes · sha256=${packed.sha256Hex.slice(0, 12)}...`;
    appendPublishLog(`确定性 Zip 打包完成：${packed.fileCount} 文件，${packed.zipSize} 字节，SHA-256 = ${packed.sha256Hex}`);

    const timestamp = Math.floor(Date.now() / 1000);
    const signature = await signRegistration(state.activePublishKey.privateKey, packed.sha256Hex, timestamp);
    const wsProto = window.location.protocol === 'http:' ? 'ws:' : 'wss:';
    const wsURL = `${wsProto}//${window.location.host}/_p2p/host/register`;
    appendPublishLog(`连接 ${wsURL} 发起 P-256 静态模式签名注册...`);

    const regResult = await new Promise((resolve, reject) => {
      const ws = new WebSocket(wsURL);
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          ws.close();
          reject(new Error('静态发布超时（60s）'));
        }
      }, 60000);

      const finishErr = (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          ws.close();
          reject(err);
        }
      };

      const finishOk = (msg) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          ws.close(1000, 'published');
          resolve(msg);
        }
      };

      ws.addEventListener('open', () => {
        ws.send(JSON.stringify({
          type: 'register',
          host_id: state.activePublishKey.hostId,
          bundle_sha256: packed.sha256Hex,
          mode: 'static',
          timestamp,
          signature,
        }));
      });

      ws.addEventListener('message', async (ev) => {
        let msg;
        try {
          msg = JSON.parse(String(ev.data));
        } catch {
          return;
        }
        if (msg.type === 'upload_required') {
          const uploadPath = String(msg.upload_url || '');
          if (!uploadPath.startsWith('/') || uploadPath.startsWith('//')) {
            finishErr(new Error(`非法的 upload_url: ${uploadPath}`));
            return;
          }
          appendPublishLog(`Server 缓存未命中，正在上传 Zip 至 ${uploadPath}...`);
          try {
            const upRes = await fetch(uploadPath, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/zip',
                'X-Upload-Token': msg.upload_token,
              },
              body: packed.zipBytes,
            });
            if (!upRes.ok) {
              const errTxt = await upRes.text();
              finishErr(new Error(`上传失败 HTTP ${upRes.status}: ${errTxt}`));
              return;
            }
            appendPublishLog('前端 Zip 上传校验成功，等待 Server 持久化确认...');
          } catch (upErr) {
            finishErr(upErr);
          }
        } else if (msg.type === 'registered') {
          finishOk(msg);
        } else if (msg.type === 'error') {
          finishErr(new Error(`Server 拒绝 [${msg.code || 'ERROR'}]: ${msg.message || ''}`));
        }
      });

      ws.addEventListener('error', () => finishErr(new Error('WebSocket 信令连接发生错误')));
      ws.addEventListener('close', () => {
        if (!settled) {
          finishErr(new Error('未收到 registered 确认前连接已关闭'));
        }
      });
    });

    const roomURL = buildRoomURL(regResult.room_id);
    appendPublishLog(`发布成功！Room "${regResult.room_id}" 已在 static 模式持久化（无需保活），访问地址: ${roomURL}`);
    setNotice(resultNotice, `发布成功！Room "${regResult.room_id}" 已持久化上线（${roomURL}）`, 'ok');

    // Sync bookmark entry in local directory.
    const existing = state.rooms.find((r) => r.roomId === regResult.room_id);
    if (existing) {
      existing.mode = 'static';
      existing.hostId = state.activePublishKey.hostId;
      existing.staticDir = '';
    } else {
      state.rooms.push({
        roomId: regResult.room_id,
        mode: 'static',
        hostId: state.activePublishKey.hostId,
        staticDir: '',
        note: '由管理控制台浏览器发布',
      });
    }
    persistRooms();
    renderRooms();
    refreshHealthAndMetrics();
  } catch (err) {
    appendPublishLog(`发布失败: ${err.message}`);
    setNotice(resultNotice, err.message, 'err');
  } finally {
    btn.disabled = false;
  }
}

function downloadTextFile(filename, content) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function updateGeneratedRoomsSnippet() {
  const kp = state.lastGeneratedKey;
  if (!kp) return;
  const rawRoom = validateRoomId($('genSampleRoomName').value);
  const roomName = rawRoom.valid ? rawRoom.roomId : 'my-static-app';
  const snippet = {
    [roomName]: {
      host_id: kp.hostId,
      mode: 'static',
    },
  };
  $('genRoomsSnippet').textContent = JSON.stringify(snippet, null, 2);
}

function initEventListeners() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab, true));
  });
  window.addEventListener('popstate', syncTabFromPath);

  $('baseDomainInput').addEventListener('change', (e) => {
    const v = e.target.value.trim().toLowerCase().replace(/^\.+/, '');
    if (v) {
      state.baseDomain = v;
      localStorage.setItem(STORAGE_DOMAIN_KEY, v);
      renderRooms();
    }
  });

  $('metricsTokenInput').addEventListener('input', saveTokenPreference);
  $('rememberTokenChk').addEventListener('change', saveTokenPreference);
  $('refreshMetricsBtn').addEventListener('click', refreshHealthAndMetrics);
  $('autoRefreshChk').addEventListener('change', (e) => {
    if (state.autoRefreshTimer) {
      clearInterval(state.autoRefreshTimer);
      state.autoRefreshTimer = null;
    }
    if (e.target.checked) {
      state.autoRefreshTimer = setInterval(refreshHealthAndMetrics, 5000);
    }
  });

  $('newRoomMode').addEventListener('change', updateRoomModeInputs);
  $('saveRoomBtn').addEventListener('click', () => {
    const notice = $('roomFormNotice');
    const idCheck = validateRoomId($('newRoomId').value);
    if (!idCheck.valid) {
      setNotice(notice, idCheck.reason, 'err');
      return;
    }
    const mode = $('newRoomMode').value;
    const hostId = $('newRoomHostId').value.trim().toLowerCase();
    const staticDir = $('newRoomStaticDir').value.trim();
    const note = $('newRoomNote').value.trim();

    if (mode === 'static_dir') {
      if (!staticDir) {
        setNotice(notice, 'static_dir 模式必须填写目录路径', 'err');
        return;
      }
    } else if (hostId && !isValidHostID(hostId)) {
      setNotice(notice, 'host_id 必须为空（仅书签）或 66 位压缩 P-256 公钥十六进制', 'err');
      return;
    }

    const entry = {
      roomId: idCheck.roomId,
      mode,
      hostId: mode === 'static_dir' ? '' : hostId,
      staticDir: mode === 'static_dir' ? staticDir : '',
      note,
    };
    const idx = state.rooms.findIndex((r) => r.roomId === entry.roomId);
    if (idx >= 0) state.rooms[idx] = entry;
    else state.rooms.push(entry);

    persistRooms();
    renderRooms();
    setNotice(notice, `已保存 Room "${entry.roomId}"`, 'ok');
  });

  $('loadDefaultsBtn').addEventListener('click', () => {
    localStorage.removeItem(STORAGE_ROOMS_KEY);
    state.rooms = loadRooms();
    renderRooms();
  });

  $('importRoomsFile').addEventListener('change', async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    $('roomsJsonEditor').value = await f.text();
  });

  $('parseRoomsBtn').addEventListener('click', () => {
    const notice = $('roomsJsonNotice');
    const parsed = parseRoomsJson($('roomsJsonEditor').value);
    if (parsed.errors.length > 0) {
      setNotice(notice, parsed.errors.join('；'), 'err');
      return;
    }
    // Preserve local display notes for matching rooms.
    const oldNotes = new Map(state.rooms.map((r) => [r.roomId, r.note]));
    state.rooms = parsed.rooms.map((r) => ({ ...r, note: oldNotes.get(r.roomId) || '' }));
    persistRooms();
    renderRooms();
    setNotice(notice, `成功校验并导入 ${state.rooms.length} 个 Room`, 'ok');
  });

  $('copyRoomsBtn').addEventListener('click', async () => {
    const notice = $('roomsJsonNotice');
    try {
      await navigator.clipboard.writeText($('roomsJsonEditor').value);
      setNotice(notice, '已复制 rooms.json 到剪贴板', 'ok');
    } catch {
      setNotice(notice, '剪贴板复制失败，请手动复制下方 JSON 内容', 'err');
    }
  });

  $('downloadRoomsBtn').addEventListener('click', () => {
    downloadTextFile('rooms.json', $('roomsJsonEditor').value + '\n');
  });

  $('publishKeyFile').addEventListener('change', async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    $('publishKeyPem').value = text;
    await loadPublishKeyFromText(text);
  });

  $('parsePublishKeyBtn').addEventListener('click', async () => {
    await loadPublishKeyFromText($('publishKeyPem').value);
  });

  $('clearPublishKeyBtn').addEventListener('click', () => {
    state.activePublishKey = null;
    $('publishKeyPem').value = '';
    $('publishKeyFile').value = '';
    setNotice($('publishKeyNotice'), '已清除内存中的私钥', '');
  });

  $('publishSourceSelect').addEventListener('change', (e) => {
    const isDir = e.target.value === 'dir';
    $('publishDirBox').hidden = !isDir;
    $('publishInlineBox').hidden = isDir;
  });

  $('publishDirInput').addEventListener('change', async (e) => {
    const files = Array.from(e.target.files || []);
    const entries = [];
    for (const file of files) {
      const rel = file.webkitRelativePath || file.name;
      const slash = rel.indexOf('/');
      const cleanRel = slash >= 0 ? rel.slice(slash + 1) : rel;
      if (!cleanRel) continue;
      const buf = new Uint8Array(await file.arrayBuffer());
      entries.push({ path: cleanRel, bytes: buf });
    }
    state.selectedDirEntries = entries;
    const totalBytes = entries.reduce((sum, item) => sum + item.bytes.length, 0);
    const hasIndex = entries.some((item) => item.path === 'index.html');
    $('publishDirSummary').textContent = entries.length === 0
      ? '未读取到文件'
      : `已选中 ${entries.length} 个文件（${totalBytes} bytes），根目录 index.html: ${hasIndex ? '已找到' : '缺失!'}`;
  });

  $('packAndPublishBtn').addEventListener('click', handlePackAndPublish);

  $('genKeyBtn').addEventListener('click', async () => {
    try {
      const kp = await generateHostKeyPair();
      state.lastGeneratedKey = kp;
      $('genHostIdOut').value = kp.hostId;
      $('genSec1Out').value = kp.sec1Pem;
      $('copyHostIdBtn').disabled = false;
      $('downloadSec1Btn').disabled = false;
      $('downloadPkcs8Btn').disabled = false;
      $('useForPublishBtn').disabled = false;
      updateGeneratedRoomsSnippet();
    } catch (err) {
      $('genRoomsSnippet').textContent = `生成失败: ${err.message}`;
    }
  });

  $('genSampleRoomName').addEventListener('input', updateGeneratedRoomsSnippet);

  $('copyHostIdBtn').addEventListener('click', async () => {
    if (!state.lastGeneratedKey) return;
    try {
      await navigator.clipboard.writeText(state.lastGeneratedKey.hostId);
      const btn = $('copyHostIdBtn');
      const orig = btn.textContent;
      btn.textContent = '已复制 ✓';
      setTimeout(() => { btn.textContent = orig; }, 1200);
    } catch {
      $('genHostIdOut').select();
    }
  });

  $('downloadSec1Btn').addEventListener('click', () => {
    if (!state.lastGeneratedKey) return;
    const room = validateRoomId($('genSampleRoomName').value);
    const fname = `${room.valid ? room.roomId : 'host'}.key`;
    downloadTextFile(fname, state.lastGeneratedKey.sec1Pem);
  });

  $('downloadPkcs8Btn').addEventListener('click', () => {
    if (!state.lastGeneratedKey) return;
    const room = validateRoomId($('genSampleRoomName').value);
    const fname = `${room.valid ? room.roomId : 'host'}-pkcs8.key`;
    downloadTextFile(fname, state.lastGeneratedKey.pkcs8Pem);
  });

  $('useForPublishBtn').addEventListener('click', async () => {
    if (!state.lastGeneratedKey) return;
    $('publishKeyPem').value = state.lastGeneratedKey.sec1Pem;
    await loadPublishKeyFromText(state.lastGeneratedKey.sec1Pem);
    switchTab('publish');
  });
}

function boot() {
  state.baseDomain = inferBaseDomain(window.location.hostname);
  $('baseDomainInput').value = state.baseDomain;

  const persistedTok = localStorage.getItem(STORAGE_TOKEN_PERSIST_KEY);
  const sessionTok = sessionStorage.getItem(SESSION_TOKEN_KEY);
  if (persistedTok) {
    $('metricsTokenInput').value = persistedTok;
    $('rememberTokenChk').checked = true;
  } else if (sessionTok) {
    $('metricsTokenInput').value = sessionTok;
  }

  $('publishInlineHtml').value = DEFAULT_INLINE_HTML;
  state.rooms = loadRooms();
  renderRooms();
  updateRoomModeInputs();
  initEventListeners();
  syncTabFromPath();
  refreshHealthAndMetrics();
}

boot();
