const params = new URLSearchParams(location.search);
const u = params.get('url') || '';
const why = params.get('reason') || '';
if (u) document.getElementById('url').textContent = u;
if (why) document.getElementById('reason').textContent = why;
document.getElementById('back').addEventListener('click', () => {
  if (history.length > 1) history.back();
  else location.href = 'edge://newtab';
});
