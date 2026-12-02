/* PhishGuard detector: feature extraction + Random Forest / XGBoost inference (pure JS, fully offline).
   Feature logic mirrors training/features.py — keep them in sync. */
const PhishDetector = (() => {
  const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
  const VOWELS = new Set(['a', 'e', 'i', 'o', 'u']);
  const isDigit = c => c >= '0' && c <= '9';
  const isLetter = c => c >= 'a' && c <= 'z';

  function parse(url) {
    let u;
    try { u = new URL(url); } catch (e) { return null; }
    let host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
    return { u, host };
  }

  function splitHost(host, M) {
    if (host.startsWith('www.')) host = host.slice(4);
    if (IPV4.test(host) || host.includes(':')) return { sld: host, suffix: '', isIp: true, sub: '' };
    for (const p of M.platform_suffixes) {
      if (host.endsWith('.' + p)) {
        const parts = host.slice(0, host.length - p.length - 1).split('.');
        return { sld: parts[parts.length - 1], suffix: p, isIp: false, sub: parts.slice(0, -1).join('.') };
      }
    }
    const labels = host.split('.');
    const n = labels.length;
    if (n >= 3 && M.second_level.includes(labels[n - 2]) && labels[n - 1].length === 2)
      return { sld: labels[n - 3], suffix: labels[n - 2] + '.' + labels[n - 1], isIp: false, sub: labels.slice(0, n - 3).join('.') };
    if (n >= 2) return { sld: labels[n - 2], suffix: labels[n - 1], isIp: false, sub: labels.slice(0, n - 2).join('.') };
    return { sld: labels[0], suffix: '', isIp: false, sub: '' };
  }

  function entropy(s) {
    if (!s.length) return 0;
    const counts = {};
    for (const c of s) counts[c] = (counts[c] || 0) + 1;
    let h = 0;
    for (const k in counts) { const p = counts[k] / s.length; h -= p * Math.log2(p); }
    return h;
  }

  function features(parts, M) {
    const { sld, suffix, isIp } = parts;
    const host = parts.host;
    const n = sld.length;
    let digits = 0, other = 0, vowels = 0, switches = 0, run = 0, best = 0;
    for (let i = 0; i < n; i++) {
      const c = sld[i];
      if (isDigit(c)) digits++;
      if (!(isLetter(c) || isDigit(c) || c === '-')) other++;
      if (VOWELS.has(c)) vowels++;
      if (isLetter(c) && !VOWELS.has(c)) { run++; if (run > best) best = run; } else run = 0;
      if (i > 0) {
        const a = sld[i - 1];
        if ((isLetter(a) && isDigit(c)) || (isDigit(a) && isLetter(c))) switches++;
      }
    }
    const hyphens = sld.split('-').length - 1;
    const prob = Object.prototype.hasOwnProperty.call(M.tld_map, suffix) ? M.tld_map[suffix] : M.tld_prior;
    // Both sklearn and XGBoost evaluate splits on float32 values, so mirror that.
    return [
      n, n + (suffix ? suffix.length + 1 : 0), digits, n ? digits / n : 0, hyphens, other,
      entropy(sld), best, n ? vowels / n : 0, switches, suffix.length,
      suffix ? suffix.split('.').length : 0, prob, isIp ? 1 : 0,
      M.keywords.filter(k => sld.includes(k)).length, host.includes('xn--') ? 1 : 0,
    ].map(Math.fround);
  }

  function predictForest(t, x, xgb) {
    let sum = 0;
    for (const root of t.roots) {
      let i = root;
      while (t.left[i] !== -1) {
        const goLeft = xgb ? x[t.feature[i]] < Math.fround(t.threshold[i]) : x[t.feature[i]] <= t.threshold[i];
        i = goLeft ? t.left[i] : t.right[i];
      }
      sum += t.value[i];
    }
    return sum;
  }

  function reasons(url, p, M) {
    const out = [];
    if (p.u.protocol !== 'https:') out.push('Connection is not HTTPS');
    if (p.u.username || p.u.password) out.push('URL contains a username/password (“@” trick)');
    if (p.parts.isIp) out.push('Site is addressed by a raw IP address');
    if (p.parts.suffix && M.platform_suffixes.includes(p.parts.suffix)) out.push(`Hosted on free platform “${p.parts.suffix}”`);
    const kw = M.keywords.filter(k => p.parts.sub.includes(k));
    if (kw.length) out.push(`Subdomain contains sensitive word(s): ${kw.join(', ')}`);
    if (p.parts.sub && p.parts.sub.split('.').length >= 3) out.push('Unusually many subdomains');
    if (p.host.includes('xn--')) out.push('Internationalised (punycode) domain — check for look-alike letters');
    if (p.parts.sld.split('-').length - 1 >= 2) out.push('Domain name contains several hyphens');
    if (/\d{4,}/.test(p.parts.sld)) out.push('Domain name contains a long run of digits');
    if (kw.length === 0 && M.keywords.some(k => p.parts.sld.includes(k))) out.push('Domain name contains a sensitive word (e.g. login, secure, verify)');
    return out;
  }

  function analyze(url, M) {
    const p = parse(url);
    if (!p) return null;
    p.parts = splitHost(p.host, M);
    p.parts.host = p.host;
    const x = features(p.parts, M);
    const rf = predictForest(M.rf, x, false) / M.rf.roots.length;
    const m = predictForest(M.xgb, x, true) + M.xgb.bias;
    const xgb = 1 / (1 + Math.exp(-m));
    const score = (rf + xgb) / 2;
    const level = score >= M.thresholds.dangerous ? 'dangerous' : score >= M.thresholds.suspicious ? 'suspicious' : 'safe';
    const registered = p.parts.isIp ? p.host : (p.parts.suffix ? p.parts.sld + '.' + p.parts.suffix : p.parts.sld);
    return { url, host: p.host, registered, rf, xgb, score, level, features: x, reasons: reasons(url, p, M) };
  }

  return { analyze };
})();
if (typeof module !== 'undefined') module.exports = PhishDetector;
