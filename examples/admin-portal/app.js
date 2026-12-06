import {
  generateHostKeyPair,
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

const STORAGE_SERVER_URL_KEY = 'p2p_web_admin_server_url_v2';
const STORAGE_DOMAIN_KEY = 'p2p_web_admin_base_domain_v2';

const TAB_PATHS = {
  bind: '/',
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
  <p>该页面通过 p2p-web 浏览器直连打包、签名并持久化发布，无需后台保活。</p>
</body>
</html>
`;

const state = {
  serverUrl: '',
  baseDomain: '',
  activeAdminKey: null,
  activePublishKey: null,
  adminRooms: [],
  selectedDirEntries: [],
  lastGeneratedKey: null,
};

const $ = (id) => document.getElementById(id);

function defaultServerUrl() {
  const saved = localStorage.getItem(STORAGE_SERVER_URL_KEY);
  if (saved) return saved;
  if (window.location.protocol === 'http:' || window.location.protocol === 'https:') {
    return window.location.origin;
  }
  return 'http://127.0.0.1:8080';
}

function defaultBaseDomain(serverUrl) {
  const saved = localStorage.getItem(STORAGE_DOMAIN_KEY);
  if (saved) return saved;
  try {
    const ep = deriveServerEndpoints(serverUrl);
    return inferBaseDomainFromHost(ep.hostname);
  } catch {
    return inferBaseDomainFromHost(window.location.hostname);
  }
}

function getEndpoints() {
  return deriveServerEndpoints($('serverUrlInput').value);
}

function buildRoomURL(roomId, endpoints) {
  const proto = endpoints.httpBase.startsWith('http://') ? 'http:' : 'https:';
  const port = endpoints.port ? `:${endpoints.port}` : '';
  const domain = state.baseDomain || inferBaseDomainFromHost(endpoints.hostname);
  return `${proto}//${roomId}.${domain}${port}/`;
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

function appendLog(preId, placeholder, line) {
  const pre = $(preId);
  const ts = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  pre.textContent += (pre.textContent === placeholder ? '' : '\n') + `[${ts}] ${line}`;
  pre.scrollTop = pre.scrollHeight;
}

function switchTab(tabName, pushHistory = true) {
  const validTab = TAB_PATHS[tabName] ? tabName : 'bind';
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
      // Ignore under file:// test environments.
    }
  }
}

function syncTabFromPath() {
  const p = window.location.pathname;
  if (p === '/publish') switchTab('publish', false);
  else if (p === '/keys') switchTab('keys', false);
  else switchTab('bind', false);
}

async function checkServerHealth() {
  const badge = $('healthBadge');
  const detail = $('healthDetailText');
  let endpoints;
  try {
    endpoints = getEndpoints();
  } catch (err) {
    badge.className = 'pill err';
    badge.textContent = 'URL 无效';
    detail.textContent = err.message;
    return;
  }

  const t0 = performance.now();
  try {
    const res = await fetch(`${endpoints.httpBase}/_p2p/health`, { cache: 'no-store' });
    const latency = Math.round(performance.now() - t0);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = await res.json();
    badge.className = 'pill ok';
    badge.textContent = `Server OK · ${latency}ms`;
    detail.textContent = `${endpoints.httpBase}/_p2p/health (${body.status || 'ok'}, ${latency} ms)`;
  } catch (err) {
    badge.className = 'pill err';
    badge.textContent = 'Server 不可达';
    detail.textContent = `请求 ${endpoints.httpBase}/_p2p/health 失败: ${err.message}`;
  }
}

async function parseKeyIntoSlot(pemText, slotName, noticeId, labelPrefix) {
  const notice = $(noticeId);
  try {
    const parsed = await parsePrivateKeyPEM(pemText);
    state[slotName] = parsed;
    setNotice(notice, `密钥就绪 (${parsed.format}) · ${labelPrefix} = ${parsed.hostId}`, 'ok');
    return parsed;
  } catch (err) {
    state[slotName] = null;
    setNotice(notice, err.message, 'err');
    return null;
  }
}

async function postAdminRequest(url, payload) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!res.ok) {
    const msg = data && data.code ? `[${data.code}] ${data.message}` : `HTTP ${res.status}: ${text}`;
    throw new Error(msg);
  }
  return data;
}

function renderAdminRoomsList(rooms) {
  const grid = $('adminRoomsGrid');
  grid.replaceChildren();

  if (!state.activeAdminKey) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = '请先在上方加载管理员私钥，然后签名拉取 Room 列表。';
    grid.appendChild(p);
    return;
  }

  if (!Array.isArray(rooms) || rooms.length === 0) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = '当前 Server 尚未绑定任何 Room。';
    grid.appendChild(p);
    return;
  }

  let endpoints = null;
  try {
    endpoints = getEndpoints();
  } catch {
    endpoints = null;
  }

  for (const r of rooms) {
    const card = document.createElement('div');
    card.className = 'room-card';

    const head = document.createElement('div');
    head.className = 'room-head';

    const domainEl = document.createElement('div');
    domainEl.className = 'room-domain';
    const domain = state.baseDomain || (endpoints ? inferBaseDomainFromHost(endpoints.hostname) : 'example.com');
    domainEl.textContent = `${r.room_id}.${domain}`;

    const badges = document.createElement('div');
    badges.style.display = 'flex';
    badges.style.gap = '6px';
    badges.style.flexWrap = 'wrap';

    const statusBadge = document.createElement('span');
    statusBadge.className = `pill ${r.status === 'online' ? 'ok' : r.status === 'static' ? 'accent' : 'warn'}`;
    statusBadge.textContent = r.status === 'online'
      ? `online (${r.clients || 0})`
      : r.status || 'offline';

    const modeBadge = document.createElement('span');
    modeBadge.className = 'pill';
    modeBadge.textContent = `mode: ${r.mode || 'any'}`;

    badges.append(statusBadge, modeBadge);
    head.append(domainEl, badges);
    card.appendChild(head);

    const hostEl = document.createElement('div');
    hostEl.className = 'mono muted';
    hostEl.textContent = `host_id: ${r.host_id}`;
    card.appendChild(hostEl);

    if (r.bundle_sha256) {
      const shaEl = document.createElement('div');
      shaEl.className = 'mono muted';
      shaEl.textContent = `bundle: ${r.bundle_sha256.slice(0, 16)}...`;
      card.appendChild(shaEl);
    }

    const actions = document.createElement('div');
    actions.className = 'row';
    actions.style.marginTop = '6px';

    if (endpoints) {
      const openLink = document.createElement('a');
      openLink.className = 'btn';
      openLink.href = buildRoomURL(r.room_id, endpoints);
      openLink.target = '_blank';
      openLink.rel = 'noopener noreferrer';
      openLink.textContent = '打开 ↗';
      actions.appendChild(openLink);
    }

    const editBtn = document.createElement('button');
    editBtn.className = 'btn secondary';
    editBtn.textContent = '填充编辑';
    editBtn.addEventListener('click', () => {
      $('bindRoomIdInput').value = r.room_id;
      $('bindHostIdInput').value = r.host_id;
      $('bindModeSelect').value = r.mode || '';
      $('bindRoomIdInput').focus();
    });
    actions.appendChild(editBtn);

    const unbindBtn = document.createElement('button');
    unbindBtn.className = 'btn danger';
    unbindBtn.textContent = '解绑';
    unbindBtn.addEventListener('click', () => {
      $('unbindRoomIdInput').value = r.room_id;
      handleAdminUnbind(r.room_id);
    });
    actions.appendChild(unbindBtn);

    card.appendChild(actions);
    grid.appendChild(card);
  }
}

async function refreshAdminRoomsList() {
  const notice = $('adminListNotice');
  const btn = $('refreshRoomsBtn');
  setNotice(notice, '');

  if (!state.activeAdminKey) {
    state.adminRooms = [];
    renderAdminRoomsList([]);
    btn.disabled = true;
    return;
  }

  let endpoints;
  try {
    endpoints = getEndpoints();
  } catch (err) {
    setNotice(notice, err.message, 'err');
    return;
  }

  btn.disabled = true;
  try {
    const timestamp = Math.floor(Date.now() / 1000);
    const signature = await signAdminList(state.activeAdminKey.privateKey, timestamp);
    const resp = await postAdminRequest(`${endpoints.httpBase}/_p2p/admin/rooms/list`, {
      timestamp,
      signature,
    });
    state.adminRooms = Array.isArray(resp?.rooms) ? resp.rooms : [];
    renderAdminRoomsList(state.adminRooms);
    setNotice(notice, `已签名拉取 ${state.adminRooms.length} 个已绑定 Room`, 'ok');
  } catch (err) {
    setNotice(notice, `拉取列表失败: ${err.message}`, 'err');
  } finally {
    btn.disabled = !state.activeAdminKey;
  }
}

async function handleAdminBind() {
  const notice = $('bindNotice');
  const btn = $('bindSubmitBtn');
  setNotice(notice, '');

  if (!state.activeAdminKey) {
    setNotice(notice, '请先加载并解析管理员私钥 PEM', 'err');
    return;
  }

  let endpoints;
  try {
    endpoints = getEndpoints();
  } catch (err) {
    setNotice(notice, err.message, 'err');
    return;
  }

  const roomCheck = validateRoomId($('bindRoomIdInput').value);
  if (!roomCheck.valid) {
    setNotice(notice, roomCheck.reason, 'err');
    return;
  }
  const hostId = $('bindHostIdInput').value.trim().toLowerCase();
  if (!isValidHostID(hostId)) {
    setNotice(notice, 'host_id 必须为 66 位压缩 P-256 公钥十六进制（02/03 开头）', 'err');
    return;
  }
  const modeCheck = validateRoomMode($('bindModeSelect').value);
  if (!modeCheck.valid) {
    setNotice(notice, modeCheck.reason, 'err');
    return;
  }

  btn.disabled = true;
  try {
    const timestamp = Math.floor(Date.now() / 1000);
    const signature = await signAdminBind(
      state.activeAdminKey.privateKey,
      roomCheck.roomId,
      hostId,
      modeCheck.mode,
      timestamp
    );
    const resp = await postAdminRequest(`${endpoints.httpBase}/_p2p/admin/rooms`, {
      room_id: roomCheck.roomId,
      host_id: hostId,
      mode: modeCheck.mode,
      timestamp,
      signature,
    });
    const modeDesc = resp.mode || 'any';
    const msg = `绑定成功：room="${resp.room_id}", host_id=${resp.host_id}, mode=${modeDesc}`;
    setNotice(notice, msg, 'ok');
    appendLog('adminLogPre', '等待管理员操作...', msg);
    await refreshAdminRoomsList();
  } catch (err) {
    const msg = `绑定失败: ${err.message}`;
    setNotice(notice, msg, 'err');
    appendLog('adminLogPre', '等待管理员操作...', msg);
  } finally {
    btn.disabled = false;
  }
}

async function handleAdminUnbind(overrideRoomId = '') {
  const notice = $('unbindNotice');
  const btn = $('unbindSubmitBtn');
  setNotice(notice, '');

  if (!state.activeAdminKey) {
    setNotice(notice, '请先加载并解析管理员私钥 PEM', 'err');
    return;
  }

  let endpoints;
  try {
    endpoints = getEndpoints();
  } catch (err) {
    setNotice(notice, err.message, 'err');
    return;
  }

  const rawRoom = typeof overrideRoomId === 'string' && overrideRoomId ? overrideRoomId : $('unbindRoomIdInput').value;
  const roomCheck = validateRoomId(rawRoom);
  if (!roomCheck.valid) {
    setNotice(notice, roomCheck.reason, 'err');
    return;
  }
  if (typeof overrideRoomId === 'string' && overrideRoomId && typeof window.confirm === 'function') {
    if (!window.confirm(`确定解绑 Room "${roomCheck.roomId}" 吗？解绑后其访问和 Host 注册将被立即吊销。`)) {
      return;
    }
  }

  btn.disabled = true;
  try {
    const timestamp = Math.floor(Date.now() / 1000);
    const signature = await signAdminUnbind(
      state.activeAdminKey.privateKey,
      roomCheck.roomId,
      timestamp
    );
    const resp = await postAdminRequest(`${endpoints.httpBase}/_p2p/admin/rooms/unbind`, {
      room_id: roomCheck.roomId,
      timestamp,
      signature,
    });
    const msg = `解绑成功：room="${resp.room_id}" 已移除`;
    setNotice(notice, msg, 'ok');
    appendLog('adminLogPre', '等待管理员操作...', msg);
    await refreshAdminRoomsList();
  } catch (err) {
    const msg = `解绑失败: ${err.message}`;
    setNotice(notice, msg, 'err');
    appendLog('adminLogPre', '等待管理员操作...', msg);
  } finally {
    btn.disabled = false;
  }
}

async function handlePackAndPublish() {
  const btn = $('packAndPublishBtn');
  const resultNotice = $('publishResultNotice');
  $('publishLogPre').textContent = '准备打包静态资源...';
  setNotice(resultNotice, '');

  if (!state.activePublishKey) {
    setNotice(resultNotice, '请先加载并解析 Host 私钥 PEM（或前往“P-256 密钥工坊”生成）', 'err');
    return;
  }

  let endpoints;
  try {
    endpoints = getEndpoints();
  } catch (err) {
    setNotice(resultNotice, err.message, 'err');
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
    appendLog('publishLogPre', '等待操作...', `确定性 Zip 打包完成：${packed.fileCount} 文件，${packed.zipSize} 字节，SHA-256 = ${packed.sha256Hex}`);

    const timestamp = Math.floor(Date.now() / 1000);
    const signature = await signRegistration(state.activePublishKey.privateKey, packed.sha256Hex, timestamp);
    const wsURL = `${endpoints.wsBase}/_p2p/host/register`;
    appendLog('publishLogPre', '等待操作...', `连接 ${wsURL} 发起 P-256 静态模式签名注册...`);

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
          const uploadFullURL = `${endpoints.httpBase}${uploadPath}`;
          appendLog('publishLogPre', '等待操作...', `Server 缓存未命中，正在上传 Zip 至 ${uploadFullURL}...`);
          try {
            const upRes = await fetch(uploadFullURL, {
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
            appendLog('publishLogPre', '等待操作...', '前端 Zip 上传校验成功，等待 Server 持久化确认...');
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

    const roomURL = buildRoomURL(regResult.room_id, endpoints);
    appendLog('publishLogPre', '等待操作...', `发布成功！Room "${regResult.room_id}" 已在 static 模式持久化（无需保活），访问地址: ${roomURL}`);
    setNotice(resultNotice, `发布成功！Room "${regResult.room_id}" 已持久化上线（${roomURL}）`, 'ok');
  } catch (err) {
    appendLog('publishLogPre', '等待操作...', `发布失败: ${err.message}`);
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

function updateGeneratedCliSnippet() {
  const kp = state.lastGeneratedKey;
  if (!kp) return;
  const rawRoom = validateRoomId($('genSampleRoomName').value);
  const roomName = rawRoom.valid ? rawRoom.roomId : 'my-app';
  let serverAddr = 'http://127.0.0.1:8080';
  try {
    serverAddr = getEndpoints().httpBase;
  } catch {
    // Keep fallback placeholder.
  }
  const domain = state.baseDomain || 'example.com';
  const lines = [
    '# 方案 A：作为 Server 管理员公钥启动 bifrost_server',
    `./bin/bifrost_server -listen :8080 -base-domain ${domain} -admin-pubkey ${kp.hostId} -cache-dir ./data/bundles`,
    '',
    '# 方案 B：作为 Host 密钥，先请求管理员动态绑定 Room',
    `./bin/host bind -admin-key ./admin.key -server ${serverAddr} -room ${roomName} -host-id ${kp.hostId}`,
    '',
    '# 然后启动 Host 或一次性发布静态前端',
    `./bin/host publish -key ./${roomName}.key -server ${serverAddr} -web-dir ./dist`,
    `./bin/host run -key ./${roomName}.key -server ${serverAddr} -web-dir ./web`,
  ];
  $('genCliSnippet').textContent = lines.join('\n');
}

function initEventListeners() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab, true));
  });
  window.addEventListener('popstate', syncTabFromPath);

  $('serverUrlInput').addEventListener('change', (e) => {
    const val = e.target.value.trim().replace(/\/+$/, '');
    if (val) {
      state.serverUrl = val;
      localStorage.setItem(STORAGE_SERVER_URL_KEY, val);
      updateGeneratedCliSnippet();
      checkServerHealth();
      if (state.activeAdminKey) refreshAdminRoomsList();
    }
  });

  $('baseDomainInput').addEventListener('change', (e) => {
    const val = e.target.value.trim().toLowerCase().replace(/^\.+/, '');
    if (val) {
      state.baseDomain = val;
      localStorage.setItem(STORAGE_DOMAIN_KEY, val);
      updateGeneratedCliSnippet();
      renderAdminRoomsList(state.adminRooms);
    }
  });

  $('checkHealthBtn').addEventListener('click', checkServerHealth);
  $('refreshRoomsBtn').addEventListener('click', refreshAdminRoomsList);

  $('adminKeyFile').addEventListener('change', async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    $('adminKeyPem').value = text;
    const parsed = await parseKeyIntoSlot(text, 'activeAdminKey', 'adminKeyNotice', 'admin_pubkey');
    $('refreshRoomsBtn').disabled = !parsed;
    if (parsed) await refreshAdminRoomsList();
    else renderAdminRoomsList([]);
  });

  $('parseAdminKeyBtn').addEventListener('click', async () => {
    const parsed = await parseKeyIntoSlot($('adminKeyPem').value, 'activeAdminKey', 'adminKeyNotice', 'admin_pubkey');
    $('refreshRoomsBtn').disabled = !parsed;
    if (parsed) await refreshAdminRoomsList();
    else renderAdminRoomsList([]);
  });

  $('clearAdminKeyBtn').addEventListener('click', () => {
    state.activeAdminKey = null;
    state.adminRooms = [];
    $('adminKeyPem').value = '';
    $('adminKeyFile').value = '';
    $('refreshRoomsBtn').disabled = true;
    setNotice($('adminKeyNotice'), '已清除内存中的管理员私钥', '');
    setNotice($('adminListNotice'), '');
    renderAdminRoomsList([]);
  });

  $('bindSubmitBtn').addEventListener('click', handleAdminBind);
  $('unbindSubmitBtn').addEventListener('click', () => handleAdminUnbind(''));

  $('publishKeyFile').addEventListener('change', async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    $('publishKeyPem').value = text;
    await parseKeyIntoSlot(text, 'activePublishKey', 'publishKeyNotice', 'host_id');
  });

  $('parsePublishKeyBtn').addEventListener('click', async () => {
    await parseKeyIntoSlot($('publishKeyPem').value, 'activePublishKey', 'publishKeyNotice', 'host_id');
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
      $('useAsAdminKeyBtn').disabled = false;
      $('useForPublishBtn').disabled = false;
      updateGeneratedCliSnippet();
    } catch (err) {
      $('genCliSnippet').textContent = `生成失败: ${err.message}`;
    }
  });

  $('genSampleRoomName').addEventListener('input', updateGeneratedCliSnippet);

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

  $('useAsAdminKeyBtn').addEventListener('click', async () => {
    if (!state.lastGeneratedKey) return;
    $('adminKeyPem').value = state.lastGeneratedKey.sec1Pem;
    const parsed = await parseKeyIntoSlot(state.lastGeneratedKey.sec1Pem, 'activeAdminKey', 'adminKeyNotice', 'admin_pubkey');
    $('refreshRoomsBtn').disabled = !parsed;
    switchTab('bind');
    if (parsed) await refreshAdminRoomsList();
  });

  $('useForPublishBtn').addEventListener('click', async () => {
    if (!state.lastGeneratedKey) return;
    $('publishKeyPem').value = state.lastGeneratedKey.sec1Pem;
    await parseKeyIntoSlot(state.lastGeneratedKey.sec1Pem, 'activePublishKey', 'publishKeyNotice', 'host_id');
    switchTab('publish');
  });
}

function boot() {
  state.serverUrl = defaultServerUrl();
  state.baseDomain = defaultBaseDomain(state.serverUrl);
  $('serverUrlInput').value = state.serverUrl;
  $('baseDomainInput').value = state.baseDomain;
  $('publishInlineHtml').value = DEFAULT_INLINE_HTML;

  initEventListeners();
  syncTabFromPath();
  checkServerHealth();
}

boot();
