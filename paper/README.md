# Research paper: PhishGuard ML (IEEE conference, two-column)

- `main.tex` is the paper. It uses `IEEEtran` in conference mode, with figures in `figures/`.
- **Build:** upload this folder to Overleaf (compiler: pdfLaTeX) or run `pdflatex main.tex` twice.
- **Reproduce every number and plot:**
  ```
  pip install pandas numpy scikit-learn xgboost matplotlib
  python experiments.py path/to/PhiUSIIL_Phishing_URL_Dataset.csv ../training figures
  python make_diagrams.py figures
  ```
  All metrics are written to `figures/results.json`.
- The UI screenshots (`figures/ui_*.png`) were rendered in headless Edge from the extension's own `content.js`, `popup.html` and `qr.js`, fed with real model outputs.
