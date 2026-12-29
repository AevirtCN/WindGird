const box = document.getElementById('enabled');
const dot = document.getElementById('dot');
const statusEl = document.getElementById('status');
chrome.storage.local.get({ enabled: true }, (v) => { box.checked = v.enabled !== false; });
box.addEventListener('change', () => chrome.storage.local.set({ enabled: box.checked }));
async function check() {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 1200);
  try {
    const r = await fetch('http://127.0.0.1:18765/health', { signal: ctrl.signal, cache: 'no-store' });
    const j = await r.json();
    dot.className = 'dot ' + (j.ok ? 'on' : 'off');
    statusEl.textContent = j.ok ? ('WindGird 在线' + (j.version ? ' · ' + j.version : '')) : 'WindGird 服务未就绪';
  } catch (_) {
    dot.className = 'dot off';
    statusEl.textContent = '未检测到 WindGird（请先启动 WindGird）';
  } finally { clearTimeout(timer); }
}
check();
