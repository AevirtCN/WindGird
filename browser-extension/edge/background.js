// WindGird Edge 下载防护扩展（Manifest V3）
// 下载创建时先暂停，询问本机 WindGird 回环服务（仅 127.0.0.1:18765）预检；
// 恶意则取消并提示，干净/可疑/服务不可用则放行继续下载。
const ENDPOINT = 'http://127.0.0.1:18765';
const RISK_EXT = new Set([
  '.exe', '.msi', '.msp', '.dll', '.scr', '.com', '.pif', '.cpl', '.bat', '.cmd', '.ps1',
  '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.jar', '.lnk', '.reg', '.iso',
  '.img', '.apk', '.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.cab', '.docm', '.xlsm',
  '.pptm', '.pdf'
]);
const pending = new Map();
let enabled = true;
let online = false;

chrome.storage.local.get({ enabled: true }, (v) => { enabled = v.enabled !== false; });
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.enabled) enabled = changes.enabled.newValue !== false;
});

function extensionOf(url, filename) {
  const clean = (s) => {
    try { s = decodeURIComponent(s); } catch (_) {}
    const q = s.split(/[?#]/)[0];
    const m = /\.([a-z0-9]{1,8})$/i.exec(q);
    return m ? '.' + m[1].toLowerCase() : '';
  };
  return extensionOfName(filename) || extensionOfName(url);
}
function extensionOfName(s) {
  if (!s) return '';
  const q = String(s).split(/[?#]/)[0];
  const m = /\.([a-z0-9]{1,8})$/i.exec(q);
  return m ? '.' + m[1].toLowerCase() : '';
}
function isRisk(item) {
  const ext = extensionOf(item.url || '', item.filename || '');
  return RISK_EXT.has(ext);
}

async function fetchWithTimeout(url, options, ms) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try { return await fetch(url, { ...options, signal: ctrl.signal, cache: 'no-store' }); }
  finally { clearTimeout(timer); }
}

async function checkOnline() {
  try {
    const r = await fetchWithTimeout(ENDPOINT + '/health', { method: 'GET' }, 900);
    if (!r.ok) return false;
    const j = await r.json();
    online = !!j.ok;
    return online;
  } catch (_) {
    online = false;
    return false;
  }
}

async function scanUrl(url, filename) {
  const r = await fetchWithTimeout(ENDPOINT + '/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, fileName: filename || '' })
  }, 90000);
  if (!r.ok) throw new Error('http-' + r.status);
  return await r.json();
}

chrome.downloads.onCreated.addListener(async (item) => {
  if (!enabled) return;
  if (!/^https?:/i.test(item.url || '')) return;
  if (!isRisk(item)) return;
  if (pending.has(item.id)) return;

  const ok = await checkOnline();
  if (!ok) return; // WindGird 没运行时不拦下载

  pending.set(item.id, { paused: false, url: item.url, filename: item.filename || '' });
  try {
    try { await chrome.downloads.pause(item.id); pending.get(item.id).paused = true; } catch (_) {}
    setBadge('…', '#2563eb');
    const result = await scanUrl(item.url, item.filename || '');
    if (result && result.verdict === 'malicious') {
      try { await chrome.downloads.cancel(item.id); } catch (_) {}
      try { await chrome.downloads.erase({ id: item.id }); } catch (_) {}
      setBadge('!', '#dc2626');
      notifyBlocked(result.fileName || item.filename || '下载文件', result.score || 0);
      return;
    }
    // 干净 / 可疑 / 扫描失败都放行；可疑会由 WindGird 自己弹通知。
    try { await chrome.downloads.resume(item.id); } catch (_) {}
    setBadge('', '#000000');
  } catch (e) {
    // 回环服务异常时恢复下载，避免把用户下载卡死
    try { await chrome.downloads.resume(item.id); } catch (_) {}
    setBadge('', '#000000');
  } finally {
    pending.delete(item.id);
  }
});

chrome.downloads.onChanged.addListener((delta) => {
  if (delta.state && (delta.state.current === 'complete' || delta.state.current === 'interrupted')) {
    pending.delete(delta.id);
  }
});

function setBadge(text, color) {
  try {
    chrome.action.setBadgeText({ text });
    chrome.action.setBadgeBackgroundColor({ color });
  } catch (_) {}
}

function notifyBlocked(name, score) {
  try {
    const pct = typeof score === 'number' ? '（' + score.toFixed(3) + '）' : '';
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'icon128.png',
      title: 'WindGird 已拦截恶意下载',
      message: name + ' 预检判定为恶意 ' + pct + '，已取消下载并移入隔离区。'
    });
  } catch (_) {}
}

// ===== 27H2：弹窗/广告跳转强力拦截（浏览器侧增强）=====
const AD_HOST_SUFFIXES = [
  'doubleclick.net', 'googlesyndication.com', 'adservice.google.com', 'googleadservices.com',
  'adnxs.com', 'adsrvr.org', 'taboola.com', 'outbrain.com', 'popads.net', 'popcash.net',
  'propellerads.com', 'adsterra.com', 'exoclick.com', 'juicyads.com', 'trafficjunky.com',
  'revcontent.com', 'mgid.com', 'zedo.com', 'advertising.com', 'adform.net', 'criteo.com',
  'pubmatic.com', 'rubiconproject.com', 'bidswitch.net', 'amazon-adsystem.com',
  'admaven.com', 'ad-maven.com', 'adcash.com', 'clickadu.com', 'hilltopads.net',
  'onclickads.net', 'popmyads.com', 'adskeeper.com', 'media.net', 'intellitxt.com',
  'union.baidu.com', 'pos.baidu.com', 'cpro.baidu.com', 'adsmind.gdtimg.com'
];
const adBlockedTabs = new Map();
function adHostOf(url) {
  try {
    const u = new URL(url);
    if (!/^https?:$/i.test(u.protocol)) return '';
    const h = u.hostname.toLowerCase();
    return AD_HOST_SUFFIXES.find(s => h === s || h.endsWith('.' + s)) || '';
  } catch (_) { return ''; }
}
async function blockAdTab(tabId, url, host) {
  if (!enabled || !tabId || !host) return false;
  const now = Date.now();
  const last = adBlockedTabs.get(tabId);
  if (last && now - last.at < 2500) return true;
  adBlockedTabs.set(tabId, { url, at: now });
  if (adBlockedTabs.size > 80) {
    for (const [k, v] of adBlockedTabs) if (now - v.at > 30000) adBlockedTabs.delete(k);
  }
  try { await chrome.tabs.remove(tabId); } catch (_) {}
  setBadge('AD', '#7c3aed');
  try {
    chrome.notifications.create({
      type: 'basic', iconUrl: 'icon128.png',
      title: 'WindGird 已拦截广告弹窗',
      message: host + ' 是已知广告/推广域名，已自动关闭该页面。'
    });
  } catch (_) {}
  return true;
}
if (chrome.tabs && chrome.tabs.onCreated) {
  chrome.tabs.onCreated.addListener((tab) => {
    if (!enabled || !tab || !tab.id) return;
    const url = tab.pendingUrl || tab.url || '';
    const host = adHostOf(url);
    if (host) blockAdTab(tab.id, url, host);
  });
}
if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (!enabled || !changeInfo || !changeInfo.url) return;
    const host = adHostOf(changeInfo.url);
    if (host) blockAdTab(tabId, changeInfo.url, host);
  });
}

// ===== V1.5.0 OneSync 网页防护：导航前快速询问本机规则，命中即跳到本地拦截页 =====
const recentNav = new Map();
async function scanNavigation(url) {
  try {
    const r = await fetchWithTimeout(ENDPOINT + '/url-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    }, 1800);
    if (!r.ok) return null;
    return await r.json();
  } catch (_) { return null; }
}

if (chrome.webNavigation && chrome.webNavigation.onBeforeNavigate) {
  chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    if (!enabled || details.frameId !== 0 || !/^https?:/i.test(details.url || '')) return;
    const adHost = adHostOf(details.url);
    if (adHost) {
      blockAdTab(details.tabId, details.url, adHost);
      return;
    }
    const now = Date.now();
    const last = recentNav.get(details.tabId);
    if (last && last.url === details.url && now - last.at < 4000) return;
    recentNav.set(details.tabId, { url: details.url, at: now });
    if (recentNav.size > 60) {
      for (const [k, v] of recentNav) if (now - v.at > 30000) recentNav.delete(k);
    }
    const result = await scanNavigation(details.url);
    if (!result || result.verdict !== 'malicious') return;
    const blocked = chrome.runtime.getURL('blocked.html') + '?url=' + encodeURIComponent(details.url) +
      '&reason=' + encodeURIComponent(result.reason || '命中 WindGird OneSync 网页防护规则');
    try { await chrome.tabs.update(details.tabId, { url: blocked }); } catch (_) {}
    try {
      chrome.notifications.create({
        type: 'basic', iconUrl: 'icon128.png', title: 'WindGird 已拦截危险网页',
        message: (result.host || details.url) + ' — ' + (result.reason || '命中网页防护规则')
      });
    } catch (_) {}
  });
}

// 扩展弹窗打开时也会调用 /health；这里在 Service Worker 启动时预热状态。
checkOnline();
