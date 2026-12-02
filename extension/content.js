// Shows a full-screen blocking warning when the current page is rated "dangerous" (red) or "suspicious" (orange).
(async () => {
  if (window.top !== window) return;
  let r;
  try { r = await chrome.runtime.sendMessage({ type: 'pageCheck' }); } catch (e) { return; }
  if (!r || !['dangerous', 'suspicious'].includes(r.level) || r.bypassed) return;

  const T = r.level === 'dangerous'
    ? { icon: '&#128680;', title: 'Dangerous site ahead', verdict: 'is likely a <b>phishing</b> site',
        main: '#c62828', dark: '#a51f1f', head: '#b71c1c', light: '#f1d5d5', tint: '#fff3f3', bg: 'rgba(80,0,0,.92)' }
    : { icon: '&#9888;&#65039;', title: 'Suspicious site', verdict: 'looks <b>suspicious</b> and could be a phishing site',
        main: '#ef6c00', dark: '#cf5d00', head: '#c25400', light: '#fde3cc', tint: '#fff6ed', bg: 'rgba(70,35,0,.88)' };

  const pct = v => Math.round(v * 100) + '%';
  const host = document.createElement('div');
  host.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;';
  const root = host.attachShadow({ mode: 'closed' });
  root.innerHTML = `
    <style>
      *{box-sizing:border-box}
      .wrap{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;padding:20px;
            background:${T.bg};font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#1f2937;
            animation:fade .15s ease-out}
      @keyframes fade{from{opacity:0}to{opacity:1}}
      .box{background:#fff;border-radius:14px;max-width:520px;width:100%;padding:28px;box-shadow:0 20px 60px rgba(0,0,0,.5)}
      .icon{font-size:44px;line-height:1}
      h1{margin:10px 0 6px;font-size:22px;color:${T.head}}
      .domain{font-weight:700;word-break:break-all}
      .meter{height:10px;background:${T.light};border-radius:5px;overflow:hidden;margin:14px 0 4px}
      .fill{height:100%;background:${T.main}}
      .small{font-size:13px;color:#6b7280}
      ul{margin:12px 0 0;padding-left:20px;font-size:14px} li{margin:3px 0}
      .warn{margin-top:14px;padding:10px 12px;background:${T.tint};border-radius:8px;font-size:14px}
      .actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:20px;align-items:center}
      button{font:inherit;border-radius:8px;padding:10px 18px;cursor:pointer;border:0}
      .back{background:${T.main};color:#fff;font-weight:600}
      .back:hover{background:${T.dark}}
      .link{background:none;color:#6b7280;padding:6px 4px;text-decoration:underline;font-size:13px}
      .link:hover{color:#1f2937}
      .spacer{flex:1}
    </style>
    <div class="wrap" role="alertdialog" aria-modal="true" aria-labelledby="t">
      <div class="box">
        <div class="icon">${T.icon}</div>
        <h1 id="t">${T.title}</h1>
        <div>PhishGuard ML thinks <span class="domain"></span> ${T.verdict}.</div>
        <div class="meter"><div class="fill" style="width:${pct(r.score)}"></div></div>
        <div class="small">Phishing probability ${pct(r.score)} &middot; Random Forest ${pct(r.rf)} &middot; XGBoost ${pct(r.xgb)}</div>
        <ul class="reasons"></ul>
        <div class="warn">Don&rsquo;t enter passwords, card numbers, OTPs or personal details on this site.</div>
        <div class="actions">
          <button class="back">Back to safety</button>
          <span class="spacer"></span>
          <button class="link proceed">Continue anyway</button>
          <button class="link trust">I trust this site</button>
        </div>
      </div>
    </div>`;
  root.querySelector('.domain').textContent = r.registered;
  root.querySelector('.reasons').replaceChildren(
    ...r.reasons.map(t => Object.assign(document.createElement('li'), { textContent: t })));
  if (!r.reasons.length) root.querySelector('.reasons').remove();

  // Block the page behind the warning: no clicks, typing, or scrolling until the user decides.
  const prevOverflow = document.documentElement.style.overflow;
  document.documentElement.style.overflow = 'hidden';
  const setInert = on => { if (document.body) document.body.inert = on; };
  setInert(true);
  if (!document.body) document.addEventListener('DOMContentLoaded', () => host.isConnected && setInert(true), { once: true });

  const close = () => {
    setInert(false);
    document.documentElement.style.overflow = prevOverflow;
    host.remove();
  };
  root.querySelector('.back').onclick = () => chrome.runtime.sendMessage({ type: 'leave' });
  root.querySelector('.proceed').onclick = async () => {
    await chrome.runtime.sendMessage({ type: 'bypass', registered: r.registered });
    close();
  };
  root.querySelector('.trust').onclick = async () => {
    await chrome.runtime.sendMessage({ type: 'trust', registered: r.registered });
    chrome.runtime.sendMessage({ type: 'pageCheck' });   // refresh the badge
    close();
  };

  document.documentElement.appendChild(host);
  root.querySelector('.back').focus();
})();
