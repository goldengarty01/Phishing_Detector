importScripts('detector.js');

let modelPromise = null;
const loadModel = () =>
  (modelPromise ??= fetch(chrome.runtime.getURL('model.json')).then(r => r.json()));

const BADGE = {
  safe: { text: 'OK', color: '#2e7d32' },
  trusted: { text: 'OK', color: '#2e7d32' },
  suspicious: { text: '?', color: '#ef6c00' },
  dangerous: { text: '!!', color: '#c62828' },
};

async function getTrusted() {
  const { trusted = [] } = await chrome.storage.local.get('trusted');
  return trusted;
}

// Router pages, NAS boxes, and local dev servers are not phishing: never flag them.
function isLocalHost(url) {
  let h;
  try { h = new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, ''); } catch (e) { return false; }
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h === '::1') return true;
  const m = h.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
  if (!m) return false;
  const [a, b] = [+m[1], +m[2]];
  return a === 10 || a === 127 || a === 0 || (a === 192 && b === 168) ||
         (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
}

// Domains the user chose "Continue anyway" for; forgotten when the browser closes.
async function getBypassed() {
  const { bypassed = [] } = await chrome.storage.session.get('bypassed');
  return bypassed;
}

async function analyze(url) {
  if (!/^https?:\/\//i.test(url || '')) return { level: 'unsupported' };
  if (isLocalHost(url)) return { level: 'local' };
  const result = PhishDetector.analyze(url, await loadModel());
  if (!result) return { level: 'unsupported' };
  if ((await getTrusted()).includes(result.registered)) {
    result.rawLevel = result.level;
    result.level = 'trusted';
  }
  return result;
}

function setBadge(tabId, level) {
  const b = BADGE[level];
  if (tabId == null || !b) return;
  chrome.action.setBadgeText({ tabId, text: b.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    switch (msg.type) {
      case 'pageCheck': {                       // from content script (sender.url is trustworthy)
        const r = await analyze(sender.url);
        setBadge(sender.tab?.id, r.level);
        if (r.registered && (await getBypassed()).includes(r.registered)) r.bypassed = true;
        return r;
      }
      case 'leave': {                           // "Back to safety" from the warning screen
        if (sender.tab?.id != null) await chrome.tabs.update(sender.tab.id, { url: 'chrome://newtab/' });
        return { ok: true };
      }
      case 'bypass': {                          // "Continue anyway": don't block this domain again this session
        const list = await getBypassed();
        if (!list.includes(msg.registered)) list.push(msg.registered);
        await chrome.storage.session.set({ bypassed: list });
        return { ok: true };
      }
      case 'check': {                           // from popup
        const r = await analyze(msg.url);
        if (msg.tabId != null) setBadge(msg.tabId, r.level);
        return r;
      }
      case 'trust': {
        const list = await getTrusted();
        if (!list.includes(msg.registered)) list.push(msg.registered);
        await chrome.storage.local.set({ trusted: list });
        return { ok: true };
      }
      case 'untrust': {
        const list = (await getTrusted()).filter(d => d !== msg.registered);
        await chrome.storage.local.set({ trusted: list });
        return { ok: true };
      }
    }
  })().then(sendResponse).catch(e => sendResponse({ level: 'error', error: String(e) }));
  return true; // async response
});
