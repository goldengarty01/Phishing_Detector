// Verifies the JS port reproduces the Python models. Run: node verify_js.js
const D = require('../extension/detector.js');
const M = require('../extension/model.json');
const V = require('./test_vectors.json');
let maxRf = 0, maxXgb = 0, flips = 0, n = 0;
for (const v of V) {
  const r = D.analyze(v.url, M); if (!r) continue; n++;
  maxRf = Math.max(maxRf, Math.abs(r.rf - v.rf));
  maxXgb = Math.max(maxXgb, Math.abs(r.xgb - v.xgb));
  if ((r.score >= 0.5) !== ((v.rf + v.xgb) / 2 >= 0.5)) flips++;
}
console.log(`checked ${n} URLs | max |Δ| RF=${maxRf.toExponential(2)} XGB=${maxXgb.toExponential(2)} | verdict flips at 0.5: ${flips}`);
process.exit(maxRf < 1e-3 && maxXgb < 1e-3 ? 0 : 1);
