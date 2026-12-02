<<<<<<< HEAD
# PhishGuard ML — phishing detector (Random Forest + XGBoost) as a Chrome extension

## Install in Chrome
1. Unzip this folder.
2. Open `chrome://extensions`, switch on **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder.
4. Browse. The toolbar badge shows **OK** (green), **?** (orange, suspicious) or **!!** (red, likely phishing).
   Click the icon for the verdict, both model scores, reasons, and a box to test any URL.
   Orange (suspicious) and red (dangerous) pages are covered by a full-screen warning (*Back to safety / Continue anyway / I trust this site*)
   that blocks the page until you choose. Local addresses (localhost, 192.168.x.x, 10.x.x.x, *.local) are never flagged.
5. **QR codes:** in the popup, *QR on this page* scans QR codes visible in the current tab; *Camera / image* opens a
   scanner tab that reads the webcam, an image file, a dropped image, or a pasted screenshot (Ctrl+V).
   The decoded link gets the same safe / suspicious / dangerous verdict; shortened links (bit.ly etc.) are flagged
   because their real destination can't be checked. QR decoding uses the bundled jsQR library (Apache-2.0).

Everything runs locally: the trained trees are exported to `extension/model.json` and evaluated in plain JavaScript.
No server, no data leaves the browser.

## Retrain
```
cd training
pip install -r requirements.txt
python train.py path/to/PhiUSIIL_Phishing_URL_Dataset.csv ../extension
node verify_js.js        # confirms the JS port matches Python predictions
```

## How it works
- Judges the **registered domain** (e.g. `docs.python.org` -> `python.org`; `x.web.app` -> `x` on the free host `web.app`).
- 16 features: name length, digits, hyphens, entropy, consonant runs, vowel ratio, suffix/TLD risk, IP host, keywords, punycode.
- Final score = average of Random Forest (80 trees) and XGBoost (150 trees). >= 0.70 suspicious, >= 0.90 dangerous.

## Why domain-only (read this)
In PhiUSIIL every legitimate URL is a bare `https://www.<domain>` (no paths, no subdomains, always HTTPS),
so a model trained on raw URL features learns "has a path = phishing" and would flag `github.com/user/repo`.
The model therefore only looks at the domain, where the two classes are comparable.

## Measured performance (held-out, unseen domains, 198k unique domains)
| Threshold | Precision | Recall | False-positive rate |
|---|---|---|---|
| 0.5 | 93.2% | 59.1% | 2.2% |
| 0.7 (suspicious) | 97.0% | 54.7% | 0.9% |
| 0.9 (dangerous) | 99.4% | 49.9% | 0.15% |

AUC 0.865. It catches obviously bad domains (random names, hyphen/digit stuffing, free-host abuse, IP hosts) but
cannot catch phishing on convincing-looking or compromised domains — that needs page-content signals or a blocklist.
Use it as an extra safety net, not your only defence.
=======
# Phishing_Detector
The project focuses on privacy-preserving detection, lightweight inference, and a more realistic evaluation of machine-learning-based phishing detection. It also examines dataset bias and model limitations to avoid relying on misleading accuracy scores.
>>>>>>> a172e221bbf7b06906a7d3353d9b97727d6ce909
