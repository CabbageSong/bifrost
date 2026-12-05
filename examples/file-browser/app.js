import { P2PClient } from './p2p-sdk.js';

const connBadge = document.getElementById('connBadge');
const alertBox = document.getElementById('alertBox');
const loginPanel = document.getElementById('loginPanel');
const loginForm = document.getElementById('loginForm');
const loginBtn = document.getElementById('loginBtn');
const userInput = document.getElementById('userInput');
const passInput = document.getElementById('passInput');
const browserPanel = document.getElementById('browserPanel');
const breadcrumbsEl = document.getElementById('breadcrumbs');
const refreshBtn = document.getElementById('refreshBtn');
const fileListBody = document.getElementById('fileListBody');

const downloadBar = document.getElementById('downloadBar');
const downloadName = document.getElementById('downloadName');
const downloadStats = document.getElementById('downloadStats');
const downloadFill = document.getElementById('downloadFill');
const cancelDownloadBtn = document.getElementById('cancelDownloadBtn');

const previewModal = document.getElementById('previewModal');
const previewBackdrop = document.getElementById('previewBackdrop');
const previewTitle = document.getElementById('previewTitle');
const previewImg = document.getElementById('previewImg');
const closePreviewBtn = document.getElementById('closePreviewBtn');

const client = new P2PClient({
  signalPath: '/_p2p/signal',
  connectTimeoutMs: 15000,
});

let authToken = '';
let currentPath = '/';
let currentPreviewUrl = null;
let activeDownloadAbort = null;

function showError(msg) {
  alertBox.textContent = msg;
  alertBox.classList.remove('hidden');
}

function clearError() {
  alertBox.textContent = '';
  alertBox.classList.add('hidden');
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / (1024 ** exp);
  return `${val.toFixed(exp === 0 ? 0 : 1)} ${units[exp]}`;
}

function formatTime(unixSec) {
  if (!unixSec) return '-';
  return new Date(unixSec * 1000).toLocaleString();
}

function revokePreviewUrl() {
  if (currentPreviewUrl) {
    URL.revokeObjectURL(currentPreviewUrl);
    currentPreviewUrl = null;
  }
  previewImg.removeAttribute('src');
}

function closePreview() {
  revokePreviewUrl();
  previewModal.classList.add('hidden');
}

closePreviewBtn.onclick = closePreview;
previewBackdrop.onclick = closePreview;
document.addEventListener('keydown', (ev) => {
  if (ev.key === 'Escape' && !previewModal.classList.contains('hidden')) {
    closePreview();
  }
});
window.addEventListener('beforeunload', () => {
  revokePreviewUrl();
  activeDownloadAbort?.abort();
  client.close();
});

client.on('statechange', (state) => {
  connBadge.className = `status ${state}`;
  if (state === 'connecting') {
    connBadge.textContent = '正在建立纯 P2P 连接...';
  } else if (state === 'connected') {
    connBadge.textContent = `纯 P2P 已连通 (${client.roomId})`;
    refreshBtn.disabled = false;
    loginBtn.disabled = false;
  } else if (state === 'failed') {
    connBadge.textContent = 'P2P 建联失败';
    refreshBtn.disabled = true;
    loginBtn.disabled = true;
    showError('纯 P2P WebRTC 建联失败：当前网络环境可能处于对称型 NAT 下或阻止了 UDP 通信。');
  } else {
    connBadge.textContent = '连接已断开';
    refreshBtn.disabled = true;
    loginBtn.disabled = true;
  }
});

function handleAuthExpired() {
  authToken = '';
  browserPanel.classList.add('hidden');
  loginPanel.classList.remove('hidden');
  showError('会话鉴权已失效或需要登录，请重新输入口令。');
}

function renderBreadcrumbs(dirPath) {
  breadcrumbsEl.textContent = '';
  const rootBtn = document.createElement('button');
  rootBtn.type = 'button';
  rootBtn.className = 'crumb-btn';
  rootBtn.textContent = '根目录 /';
  rootBtn.onclick = () => loadDirectory('/');
  breadcrumbsEl.appendChild(rootBtn);

  const parts = dirPath.split('/').filter(Boolean);
  let acc = '';
  for (const part of parts) {
    acc += `/${part}`;
    const target = acc;
    const sep = document.createElement('span');
    sep.textContent = '›';
    breadcrumbsEl.appendChild(sep);

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'crumb-btn';
    btn.textContent = part;
    btn.onclick = () => loadDirectory(target);
    breadcrumbsEl.appendChild(btn);
  }
}

async function loadDirectory(dirPath) {
  clearError();
  try {
    const res = await client.rpc('fs.list', { path: dirPath, token: authToken });
    currentPath = res.path || dirPath;
    renderBreadcrumbs(currentPath);
    renderEntries(res.entries || []);
    loginPanel.classList.add('hidden');
    browserPanel.classList.remove('hidden');
  } catch (err) {
    if (err.code === 'UNAUTHORIZED') {
      handleAuthExpired();
      return;
    }
    showError(`加载目录失败 [${err.code || 'ERROR'}]: ${err.message}`);
  }
}

function renderEntries(entries) {
  fileListBody.textContent = '';
  if (entries.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 4;
    td.textContent = '当前目录为空';
    td.style.color = '#656d76';
    tr.appendChild(td);
    fileListBody.appendChild(tr);
    return;
  }

  for (const entry of entries) {
    const tr = document.createElement('tr');

    const nameTd = document.createElement('td');
    if (entry.is_dir) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'entry-link';
      btn.textContent = `[目录] ${entry.name}`;
      btn.onclick = () => loadDirectory(entry.path);
      nameTd.appendChild(btn);
    } else {
      nameTd.textContent = entry.name;
    }

    const sizeTd = document.createElement('td');
    sizeTd.textContent = entry.is_dir ? '-' : formatBytes(entry.size);

    const timeTd = document.createElement('td');
    timeTd.textContent = formatTime(entry.mod_time);

    const actTd = document.createElement('td');
    const group = document.createElement('div');
    group.className = 'action-group';

    if (!entry.is_dir) {
      if (entry.previewable) {
        const prevBtn = document.createElement('button');
        prevBtn.type = 'button';
        prevBtn.className = 'btn small';
        prevBtn.textContent = '缩略图';
        prevBtn.onclick = () => previewImage(entry);
        group.appendChild(prevBtn);
      }

      const dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.className = 'btn primary small';
      dlBtn.textContent = '流式下载';
      // Must be invoked directly inside click handler to preserve Chromium User Activation!
      dlBtn.onclick = () => startStreamingDownload(entry);
      group.appendChild(dlBtn);
    }

    actTd.appendChild(group);
    tr.append(nameTd, sizeTd, timeTd, actTd);
    fileListBody.appendChild(tr);
  }
}

async function previewImage(entry) {
  clearError();
  try {
    const bytes = await client.rpc('fs.preview', { path: entry.path, token: authToken });
    revokePreviewUrl();
    const mime = entry.name.toLowerCase().endsWith('.webp') ? 'image/webp' : 'image/jpeg';
    currentPreviewUrl = URL.createObjectURL(new Blob([bytes], { type: mime }));
    previewTitle.textContent = `预览：${entry.name}`;
    previewImg.src = currentPreviewUrl;
    previewModal.classList.remove('hidden');
  } catch (err) {
    if (err.code === 'UNAUTHORIZED') {
      handleAuthExpired();
      return;
    }
    showError(`预览失败 [${err.code || 'ERROR'}]: ${err.message}`);
  }
}

async function startStreamingDownload(entry) {
  clearError();
  if (activeDownloadAbort) {
    showError('已有正在进行的下载任务，请等待完成或先取消当前下载');
    return;
  }

  const abortCtrl = new AbortController();
  activeDownloadAbort = abortCtrl;
  cancelDownloadBtn.onclick = () => abortCtrl.abort();

  downloadName.textContent = `下载中：${entry.name}`;
  downloadStats.textContent = '准备中...';
  downloadFill.style.width = '0%';
  downloadBar.classList.remove('hidden');

  try {
    await client.downloadStream({
      method: 'fs.download',
      params: { path: entry.path, token: authToken },
      suggestedName: entry.name,
      signal: abortCtrl.signal,
      onProgress: ({ receivedBytes, totalBytes }) => {
        if (totalBytes > 0) {
          const pct = Math.min(100, Math.round((receivedBytes / totalBytes) * 100));
          downloadFill.style.width = `${pct}%`;
          downloadStats.textContent = `${pct}% (${formatBytes(receivedBytes)} / ${formatBytes(totalBytes)})`;
        } else {
          downloadStats.textContent = formatBytes(receivedBytes);
        }
      },
    });
  } catch (err) {
    if (err.code === 'UNAUTHORIZED') {
      handleAuthExpired();
    } else if (err.code === 'ERR_UNSUPPORTED_BROWSER') {
      showError('大文件防 OOM 流式下载仅支持 Chromium 内核浏览器（Chrome / Edge），不支持降级方案。');
    } else if (err.name !== 'AbortError' && err.code !== 'ERR_STREAM_ABORTED') {
      showError(`下载失败 [${err.code || 'ERROR'}]: ${err.message}`);
    }
  } finally {
    activeDownloadAbort = null;
    downloadBar.classList.add('hidden');
  }
}

loginForm.onsubmit = async (ev) => {
  ev.preventDefault();
  clearError();
  loginBtn.disabled = true;
  try {
    const res = await client.rpc('auth.login', {
      user: userInput.value.trim(),
      pass: passInput.value,
    });
    authToken = res.token || '';
    passInput.value = '';
    await loadDirectory('/');
  } catch (err) {
    showError(`登录失败 [${err.code || 'ERROR'}]: ${err.message}`);
  } finally {
    loginBtn.disabled = false;
  }
};

refreshBtn.onclick = () => loadDirectory(currentPath);

async function bootstrap() {
  try {
    await client.connect();
    const status = await client.rpc('auth.status', {});
    if (!status.file_service) {
      showError('当前 Host 未启用文件共享服务（启动 Host 时请指定 -share-dir 参数）');
      return;
    }
    if (status.auth_required) {
      loginPanel.classList.remove('hidden');
    } else {
      await loadDirectory('/');
    }
  } catch (err) {
    if (err.code !== 'ERR_ICE_FAILED') {
      showError(`初始化连接失败 [${err.code || 'ERROR'}]: ${err.message}`);
    }
  }
}

bootstrap();
