/* QR scanning helpers shared by the popup and the scanner page.
   Decoding uses lib/jsQR.js; the decoded link is judged by the same phishing model as normal pages. */
const QR = (() => {
  const LABEL = {
    safe: '✅ Looks legitimate', trusted: '✅ Trusted by you', suspicious: '⚠️ Suspicious',
    dangerous: '🚨 Likely phishing', unsupported: 'ℹ️ Nothing to check here', local: '🏠 Local / private address',
    notlink: 'ℹ️ Not a web link', error: '❌ Something went wrong',
  };
  // Link shorteners hide the real destination — common in QR phishing ("quishing").
  const SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at',
    'rb.gy', 't.ly', 'buff.ly', 'tiny.cc', 'bl.ink', 's.id', 'qrco.de', 'qr.codes', 'v.gd', 'shorte.st', 'lnkd.in',
  ]);
  const pct = v => Math.round(v * 100) + '%';

  function toCanvas(src, w, h, maxDim) {
    const s = Math.min(1, maxDim / Math.max(w, h));
    const c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(w * s));
    c.height = Math.max(1, Math.round(h * s));
    const ctx = c.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(src, 0, 0, c.width, c.height);
    return { c, ctx };
  }

  // Find every QR code in an image, bitmap or video frame. jsQR returns one code per pass,
  // so each found code is painted over and the image is scanned again.
  function decodeAll(src, w, h, { max = 6, maxDim = 2000, inversion = 'attemptBoth' } = {}) {
    const found = [];
    const sizes = maxDim > 800 ? [maxDim, 800] : [maxDim];   // a smaller second pass helps with noisy images
    for (const dim of sizes) {
      if (found.length) break;
      const { c, ctx } = toCanvas(src, w, h, dim);
      for (let i = 0; i < max; i++) {
        const img = ctx.getImageData(0, 0, c.width, c.height);
        const code = jsQR(img.data, c.width, c.height, { inversionAttempts: inversion });
        if (!code) break;
        if (code.data && !found.includes(code.data)) found.push(code.data);
        const L = code.location;
        const pts = [L.topLeftCorner, L.topRightCorner, L.bottomRightCorner, L.bottomLeftCorner];
        const cx = pts.reduce((a, p) => a + p.x, 0) / 4, cy = pts.reduce((a, p) => a + p.y, 0) / 4;
        ctx.fillStyle = '#fff';
        ctx.beginPath();
        pts.forEach((p, k) => ctx[k ? 'lineTo' : 'moveTo'](cx + (p.x - cx) * 1.25, cy + (p.y - cy) * 1.25));
        ctx.closePath();
        ctx.fill();
      }
    }
    return found;
  }

  function toUrl(text) {
    const t = text.trim();
    if (/^https?:\/\/\S+$/i.test(t)) return t;
    if (/^(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?([/?#]\S*)?$/i.test(t)) return 'https://' + t;
    return null;
  }

  async function check(text) {
    const url = toUrl(text);
    if (!url) return { level: 'notlink', text };
    const r = await chrome.runtime.sendMessage({ type: 'check', url });
    return { ...r, text, url };
  }

  const add = (parent, tag, cls, text) => {
    const e = parent.appendChild(document.createElement(tag));
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };

  function render(r) {
    // A shortener's own domain is legitimate, so the model would say "safe" — but the target is unknown.
    const short = r.registered && SHORTENERS.has(r.registered) && (r.level === 'safe' || r.level === 'trusted');
    const el = document.createElement('div');
    el.className = 'qr-card ' + (short ? 'suspicious' : r.level);
    add(el, 'div', 'qr-verdict', short ? '⚠️ Shortened link — destination hidden' : (LABEL[r.level] || r.level));
    add(el, 'div', 'qr-link', r.url || r.text);
    if (r.registered) add(el, 'div', 'qr-score', `Phishing probability ${pct(r.score)} · site: ${r.registered}`);
    const notes = [...(r.reasons || [])];
    if (short) notes.unshift(`${r.registered} is a link shortener, so the real website can't be checked. Only open it if you trust whoever gave you this QR code.`);
    if (r.level === 'notlink') notes.push('This QR code contains text, not a website link.');
    if (r.level === 'dangerous') notes.push('Do not open this link or enter any details on it.');
    if (notes.length) {
      const ul = add(el, 'ul', 'qr-reasons');
      notes.forEach(t => add(ul, 'li', null, t));
    }
    const actions = add(el, 'div', 'qr-actions');
    if (r.url && r.level !== 'dangerous') {
      const open = add(actions, 'button', null, r.level === 'suspicious' || short ? 'Open anyway' : 'Open link');
      open.onclick = () => chrome.tabs.create({ url: r.url });
    }
    const copy = add(actions, 'button', null, 'Copy');
    copy.onclick = async () => {
      await navigator.clipboard.writeText(r.url || r.text);
      copy.textContent = 'Copied ✓';
    };
    return el;
  }

  function note(text) {
    const e = document.createElement('div');
    e.className = 'qr-note';
    e.textContent = text;
    return e;
  }

  return { LABEL, decodeAll, check, render, note, toUrl };
})();
