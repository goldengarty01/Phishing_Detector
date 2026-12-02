const $ = id => document.getElementById(id);
const LABEL = QR.LABEL;
const pct = v => Math.round(v * 100) + '%';
const send = m => chrome.runtime.sendMessage(m);

async function render(r, tabId) {
  $('card').className = 'card ' + r.level;
  $('verdict').textContent = LABEL[r.level] || r.level;
  if (!r.registered) {
    $('site').textContent = r.error ||
      (r.level === 'local' ? 'Your own network or computer — not checked.' : 'Open a regular http(s) web page.');
    return;
  }
  $('site').textContent = r.registered;
  $('fill').style.width = pct(r.score);
  $('score').textContent = `Phishing probability: ${pct(r.score)} (average of both models)`;
  $('models').hidden = false;
  $('rf').textContent = pct(r.rf);
  $('xgb').textContent = pct(r.xgb);
  $('reasons').replaceChildren(...r.reasons.map(t => Object.assign(document.createElement('li'), { textContent: t })));
  const btn = $('trustBtn');
  btn.hidden = false;
  const trusted = r.level === 'trusted';
  btn.textContent = trusted ? `Stop trusting ${r.registered}` : `Always trust ${r.registered}`;
  btn.onclick = async () => {
    await send({ type: trusted ? 'untrust' : 'trust', registered: r.registered });
    render(await send({ type: 'check', url: r.url, tabId }), tabId);
  };
}

let currentTab;
(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tab;
  render(await send({ type: 'check', url: tab?.url, tabId: tab?.id }), tab?.id);
})();

$('go').onclick = async () => {
  let u = $('url').value.trim();
  if (!u) return;
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  const r = await send({ type: 'check', url: u });
  $('manualOut').textContent = r.level === 'local' ? LABEL.local : r.registered
    ?`${LABEL[r.level]} — ${pct(r.score)} (RF ${pct(r.rf)}, XGB ${pct(r.xgb)})` : 'Could not parse that URL.';
};
$('url').addEventListener('keydown', e => e.key === 'Enter' && $('go').click());

// ---- QR scanning ----
$('scanPage').onclick = async () => {
  const out = $('qrOut');
  out.replaceChildren(QR.note('Scanning the visible page…'));
  let shot;
  try {
    shot = await chrome.tabs.captureVisibleTab(currentTab?.windowId, { format: 'png' });
  } catch (e) {
    out.replaceChildren(QR.note("This page can't be scanned (browser pages are off-limits). Try the camera / image scanner."));
    return;
  }
  const img = new Image();
  img.src = shot;
  await img.decode();
  const texts = QR.decodeAll(img, img.naturalWidth, img.naturalHeight, { maxDim: 2400 });
  if (!texts.length) {
    out.replaceChildren(QR.note('No QR code found in the visible part of this page. Scroll so the code is fully on screen.'));
    return;
  }
  out.replaceChildren(...await Promise.all(texts.map(async t => QR.render(await QR.check(t)))));
};
$('openScanner').onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL('scanner.html') });
