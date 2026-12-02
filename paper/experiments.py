"""Reproduces PhishGuard ML training (training/train.py) and runs the extra experiments for the paper.
Usage: python -I experiments.py <PhiUSIIL csv> <project training dir> <figure out dir>
Writes figures (PDF) and results.json."""
import json, sys, time, re
from urllib.parse import urlparse
import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score, roc_auc_score,
                             average_precision_score, confusion_matrix, roc_curve, precision_recall_curve,
                             brier_score_loss)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

CSV, TRAIN_DIR, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, TRAIN_DIR)
import features as F

SEED = 42
R = {}
plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.titlesize": 8, "axes.labelsize": 8,
                     "legend.fontsize": 7, "xtick.labelsize": 7, "ytick.labelsize": 7,
                     "axes.spines.top": False, "axes.spines.right": False, "savefig.bbox": "tight",
                     "savefig.pad_inches": 0.02})
C = {"rf": "#2a6f97", "xgb": "#c8553d", "ens": "#1b1b1b", "lr": "#7a7a7a", "ngram": "#6a994e"}
W1 = 3.4  # IEEE column width (in)

# ---------------- 1. raw dataset audit ----------------
raw = pd.read_csv(CSV, usecols=["URL", "label"])
raw["phish"] = (raw["label"] == 0).astype(int)
def url_props(u):
    p = urlparse(u)
    host = (p.hostname or "").lower()
    return pd.Series(dict(https=p.scheme == "https", has_path=len(p.path.strip("/")) > 0 or bool(p.query),
                          www=host.startswith("www."), url_len=len(u),
                          n_dots=host.count(".")))
props = raw["URL"].apply(url_props)
audit = {}
for lab, name in [(0, "legit"), (1, "phish")]:
    m = raw["phish"] == lab
    audit[name] = dict(n=int(m.sum()), https=float(props.loc[m, "https"].mean()),
                       has_path=float(props.loc[m, "has_path"].mean()), www=float(props.loc[m, "www"].mean()),
                       url_len_median=float(props.loc[m, "url_len"].median()))
R["raw_audit"] = audit
print("raw audit", json.dumps(audit, indent=1))

# ---------------- 2. shortcut experiment: naive full-URL lexical model ----------------
def naive_feats(u):
    p = urlparse(u); host = (p.hostname or "")
    return [len(u), len(host), host.count("."), u.count("-"), u.count("/"), sum(c.isdigit() for c in u),
            int(p.scheme == "https"), len(p.path), len(p.query), int(host.startswith("www."))]
NAIVE = ["url_len", "host_len", "host_dots", "hyphens", "slashes", "digits", "https", "path_len", "query_len", "www"]
Xn = np.array([naive_feats(u) for u in raw["URL"]], dtype=float)
Xn_tr, Xn_te, yn_tr, yn_te = train_test_split(Xn, raw["phish"].values, test_size=0.2, stratify=raw["phish"], random_state=SEED)
naive = RandomForestClassifier(n_estimators=80, max_depth=14, min_samples_leaf=5, n_jobs=-1, random_state=SEED).fit(Xn_tr, yn_tr)
pn = naive.predict_proba(Xn_te)[:, 1]
SANITY = ["https://github.com/torvalds/linux", "https://mail.google.com/mail/u/0/", "https://docs.python.org/3/",
          "https://en.wikipedia.org/wiki/Phishing", "https://www.amazon.in/gp/cart", "https://stackoverflow.com/questions/1",
          "https://www.irctc.co.in", "https://news.ycombinator.com", "https://paypal-secure-login-verify.xyz/signin",
          "http://192.168.4.7/bank/login.php", "https://xk3j9qzv7t.web.app/", "https://secure-update-account-4421.top/",
          "https://my-bank-verify.firebaseapp.com/", "https://paypal.com.account-confirm.info/"]
R["naive"] = dict(acc=float(accuracy_score(yn_te, pn >= .5)), auc=float(roc_auc_score(yn_te, pn)),
                  f1=float(f1_score(yn_te, pn >= .5)),
                  sanity={u: float(naive.predict_proba(np.array([naive_feats(u)]))[0, 1]) for u in SANITY},
                  importance=dict(zip(NAIVE, map(float, naive.feature_importances_))))
print("naive", R["naive"])

# ---------------- 3. domain-level dataset (identical to train.py) ----------------
def build(df_raw):
    df = df_raw[["URL", "phish"]].copy()
    df["reg"] = df["URL"].map(F.registered_domain)
    df = df[df["reg"] != ""]
    g = df.groupby("reg")["phish"].agg(["mean", "size"])
    clean = g[(g["mean"] == 0) | (g["mean"] == 1)].index
    R.setdefault("dedup", dict(rows_raw=int(len(df_raw)), domains_total=int(len(g)),
                               domains_conflicting=int(len(g) - len(clean))))
    return df[df["reg"].isin(clean)].drop_duplicates("reg").reset_index(drop=True)
df = build(raw)
df["suffix"] = df["URL"].map(lambda u: F.split_host(F.get_host(u))[1])
R["dedup"].update(domains_used=int(len(df)), phish_share=float(df.phish.mean()))
print("dedup", R["dedup"])

def encode(train_df, M=20):
    prior = float(train_df["phish"].mean())
    agg = train_df.groupby("suffix")["phish"].agg(["sum", "count"])
    return {s: float((r["sum"] + M * prior) / (r["count"] + M)) for s, r in agg.iterrows()}, prior

def matrix(d, tld_map, prior):
    return np.array([F.extract(u, tld_map, prior) for u in d["URL"]], dtype=np.float64)

def fit_models(Xtr, ytr, seed):
    rf = RandomForestClassifier(n_estimators=80, max_depth=14, min_samples_leaf=5, n_jobs=-1, random_state=seed).fit(Xtr, ytr)
    xgb = XGBClassifier(n_estimators=150, max_depth=5, learning_rate=0.1, subsample=0.85, colsample_bytree=0.85,
                        eval_metric="logloss", n_jobs=-1, random_state=seed).fit(Xtr, ytr)
    return rf, xgb

def metrics(y, p, thr=0.5):
    pred = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    return dict(acc=float(accuracy_score(y, pred)), prec=float(precision_score(y, pred, zero_division=0)),
                rec=float(recall_score(y, pred)), f1=float(f1_score(y, pred)), auc=float(roc_auc_score(y, p)),
                prauc=float(average_precision_score(y, p)), fpr=float(fp / (fp + tn)),
                tp=int(tp), fp=int(fp), tn=int(tn), fn=int(fn))

train_df, test_df = train_test_split(df, test_size=0.2, stratify=df["phish"], random_state=SEED)
tld_map, prior = encode(train_df)
Xtr, ytr = matrix(train_df, tld_map, prior), train_df["phish"].values
Xte, yte = matrix(test_df, tld_map, prior), test_df["phish"].values
R["split"] = dict(train=int(len(train_df)), test=int(len(test_df)), test_phish=int(yte.sum()), n_suffixes=len(tld_map))

t0 = time.time(); rf, xgb = fit_models(Xtr, ytr, SEED); R["train_seconds"] = time.time() - t0
p_rf, p_xgb = rf.predict_proba(Xte)[:, 1], xgb.predict_proba(Xte)[:, 1]
p_ens = (p_rf + p_xgb) / 2

# baselines
maj = np.full_like(yte, 0, dtype=float)
lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)).fit(Xtr, ytr)
p_lr = lr.predict_proba(Xte)[:, 1]
def heuristic(d):
    out = []
    for u in d["URL"]:
        sld, suffix, ip = F.split_host(F.get_host(u))
        hit = ip or suffix in F.PLATFORM_SUFFIXES or sld.count("-") >= 2 or bool(re.search(r"\d{4,}", sld)) \
              or any(k in sld for k in F.KEYWORDS) or "xn--" in u
        out.append(float(hit))
    return np.array(out)
p_heur = heuristic(test_df)
# learned character n-gram representation of the registered domain (no hand-crafted features)
ng = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=3, sublinear_tf=True, max_features=300000),
                   LogisticRegression(max_iter=3000, C=4.0))
ng.fit(train_df["reg"], ytr); p_ng = ng.predict_proba(test_df["reg"])[:, 1]

R["models"] = {
    "Majority class": metrics(yte, maj) | {"auc": 0.5, "prauc": float(yte.mean())},
    "Keyword/structure heuristic": metrics(yte, p_heur) | {"auc": float(roc_auc_score(yte, p_heur))},
    "Logistic regression (16 feat.)": metrics(yte, p_lr),
    "Char n-gram TF-IDF + LR": metrics(yte, p_ng),
    "Random Forest": metrics(yte, p_rf),
    "XGBoost": metrics(yte, p_xgb),
    "Ensemble (RF+XGB)": metrics(yte, p_ens),
}
R["ensemble_thresholds"] = {str(t): metrics(yte, p_ens, t) for t in (0.3, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95)}
R["brier"] = dict(rf=float(brier_score_loss(yte, p_rf)), xgb=float(brier_score_loss(yte, p_xgb)), ens=float(brier_score_loss(yte, p_ens)))
for k, v in R["models"].items(): print(f"{k:34s} {v}")

# three-way policy breakdown
lvl = np.where(p_ens >= .9, 2, np.where(p_ens >= .7, 1, 0))
R["policy"] = {name: dict(legit=int(((lvl == i) & (yte == 0)).sum()), phish=int(((lvl == i) & (yte == 1)).sum()))
               for i, name in enumerate(["safe", "suspicious", "dangerous"])}

# sub-group recall
sfx = test_df["suffix"].values
plat = np.isin(sfx, F.PLATFORM_SUFFIXES)
ipm = np.array([F.split_host(F.get_host(u))[2] for u in test_df["URL"]])
def grp(mask):
    m = mask & (yte == 1)
    return dict(n_phish=int(m.sum()), recall_07=float((p_ens[m] >= .7).mean()) if m.sum() else None,
                n_legit=int((mask & (yte == 0)).sum()),
                fpr_07=float((p_ens[mask & (yte == 0)] >= .7).mean()) if (mask & (yte == 0)).sum() else None)
R["groups"] = {"Free-hosting platform": grp(plat), "IP-address host": grp(ipm),
               "Ordinary registered domain": grp(~plat & ~ipm)}
top_tlds = pd.Series(sfx[yte == 1]).value_counts().head(8).index
R["groups_tld"] = {t: grp(sfx == t) for t in top_tlds}

# feature importance
R["imp_xgb_gain"] = {F.FEATURE_NAMES[i]: float(xgb.get_booster().get_score(importance_type="gain").get(f"f{i}", 0.0))
                     for i in range(len(F.FEATURE_NAMES))}
R["imp_rf"] = dict(zip(F.FEATURE_NAMES, map(float, rf.feature_importances_)))

# ablation: drop suffix risk prior; drop platform-suffix handling is structural so skip; lexical-only
def ablate(cols_drop):
    keep = [i for i, n in enumerate(F.FEATURE_NAMES) if n not in cols_drop]
    a, b = fit_models(Xtr[:, keep], ytr, SEED)
    p = (a.predict_proba(Xte[:, keep])[:, 1] + b.predict_proba(Xte[:, keep])[:, 1]) / 2
    return metrics(yte, p, 0.7) | {"auc_": float(roc_auc_score(yte, p))}
R["ablation"] = {
    "All 16 features": metrics(yte, p_ens, 0.7),
    "w/o suffix risk prior (tld_prob)": ablate({"tld_prob"}),
    "w/o suffix features (tld_prob, suffix_len, suffix_labels)": ablate({"tld_prob", "suffix_len", "suffix_labels"}),
    "w/o keyword count": ablate({"kw_in_sld"}),
    "w/o character statistics (entropy, consonant run, vowel ratio, switches)": ablate(
        {"sld_entropy", "sld_max_consonant_run", "sld_vowel_ratio", "sld_letter_digit_switches"}),
}

# repeated splits (5 seeds)
rep = []
for s in range(5):
    a_df, b_df = train_test_split(df, test_size=0.2, stratify=df["phish"], random_state=100 + s)
    tm, pr = encode(a_df)
    A, B = matrix(a_df, tm, pr), matrix(b_df, tm, pr)
    r1, x1 = fit_models(A, a_df.phish.values, 100 + s)
    p = (r1.predict_proba(B)[:, 1] + x1.predict_proba(B)[:, 1]) / 2
    yb = b_df.phish.values
    rep.append(dict(auc=roc_auc_score(yb, p), prauc=average_precision_score(yb, p),
                    prec07=precision_score(yb, p >= .7), rec07=recall_score(yb, p >= .7),
                    fpr07=float(((p >= .7) & (yb == 0)).sum() / (yb == 0).sum())))
R["repeated"] = {k: dict(mean=float(np.mean([r[k] for r in rep])), std=float(np.std([r[k] for r in rep], ddof=1)))
                 for k in rep[0]}

# sanity URLs
R["sanity"] = {}
for u in SANITY:
    x = np.array([F.extract(u, tld_map, prior)])
    R["sanity"][u] = dict(rf=float(rf.predict_proba(x)[0, 1]), xgb=float(xgb.predict_proba(x)[0, 1]),
                          naive=R["naive"]["sanity"][u])

# python inference latency (per-URL, single)
sample = test_df["URL"].values[:2000]
t0 = time.perf_counter()
for u in sample: F.extract(u, tld_map, prior)
R["py_feature_us"] = (time.perf_counter() - t0) / len(sample) * 1e6

# ---------------- figures ----------------
def save(fig, name): fig.savefig(f"{OUT}/{name}.pdf"); fig.savefig(f"{OUT}/{name}.png", dpi=200); plt.close(fig)

fig, ax = plt.subplots(figsize=(W1, 2.4))
for name, p, c, ls in [("Ensemble", p_ens, C["ens"], "-"), ("Random Forest", p_rf, C["rf"], "--"),
                       ("XGBoost", p_xgb, C["xgb"], ":"), ("Char n-gram LR", p_ng, C["ngram"], "-."),
                       ("Logistic reg.", p_lr, C["lr"], (0, (1, 1)))]:
    f_, t_, _ = roc_curve(yte, p)
    ax.plot(f_, t_, color=c, ls=ls, lw=1.2, label=f"{name} (AUC {roc_auc_score(yte, p):.3f})")
ax.plot([0, 1], [0, 1], color="#bbbbbb", lw=.8)
ax.set_xlabel("False-positive rate"); ax.set_ylabel("True-positive rate (recall)")
ax.legend(loc="lower right", frameon=False); save(fig, "roc")

fig, ax = plt.subplots(figsize=(W1, 2.4))
for name, p, c, ls in [("Ensemble", p_ens, C["ens"], "-"), ("Random Forest", p_rf, C["rf"], "--"),
                       ("XGBoost", p_xgb, C["xgb"], ":"), ("Char n-gram LR", p_ng, C["ngram"], "-."),
                       ("Logistic reg.", p_lr, C["lr"], (0, (1, 1)))]:
    pr_, rc_, _ = precision_recall_curve(yte, p)
    ax.plot(rc_, pr_, color=c, ls=ls, lw=1.2, label=f"{name} (AP {average_precision_score(yte, p):.3f})")
ax.axhline(yte.mean(), color="#bbbbbb", lw=.8)
for t, mk, off in [(0.7, "o", (14, -30)), (0.9, "s", (-34, -14))]:
    m = metrics(yte, p_ens, t); ax.plot(m["rec"], m["prec"], mk, color=C["ens"], ms=4)
    ax.annotate(f"$\\tau$={t}", (m["rec"], m["prec"]), textcoords="offset points", xytext=off, fontsize=7,
                arrowprops=dict(arrowstyle="-", lw=.5, color="#555555"))
ax.set_xlabel("Recall"); ax.set_ylabel("Precision"); ax.set_ylim(0, 1.02)
ax.legend(loc="lower left", frameon=False); save(fig, "pr")

fig, ax = plt.subplots(figsize=(W1, 2.0))
bins = np.linspace(0, 1, 41)
ax.hist(p_ens[yte == 0], bins=bins, color=C["rf"], alpha=.75, label="Legitimate domains")
ax.hist(p_ens[yte == 1], bins=bins, color=C["xgb"], alpha=.75, label="Phishing domains")
ax.set_yscale("log")
for t in (0.7, 0.9): ax.axvline(t, color="k", lw=.8, ls="--")
ax.set_ylim(1, 3e4)
ax.text(0.695, 1.4, "$\\tau_s$", fontsize=7, ha="right"); ax.text(0.895, 1.4, "$\\tau_d$", fontsize=7, ha="right")
ax.set_xlabel("Ensemble phishing score"); ax.set_ylabel("Domains (log)"); ax.legend(frameon=False, loc="upper center", ncol=2)
save(fig, "score_hist")

fig, ax = plt.subplots(figsize=(W1, 2.1))
ts = np.linspace(0.05, 0.99, 95)
P = [precision_score(yte, p_ens >= t, zero_division=1) for t in ts]
Rc = [recall_score(yte, p_ens >= t) for t in ts]
FP = [((p_ens >= t) & (yte == 0)).sum() / (yte == 0).sum() for t in ts]
ax.plot(ts, P, color=C["rf"], label="Precision"); ax.plot(ts, Rc, color=C["xgb"], label="Recall")
ax.plot(ts, np.array(FP) * 10, color=C["ens"], ls="--", label="FPR $\\times$10")
for t in (0.7, 0.9): ax.axvline(t, color="#999999", lw=.7, ls=":")
ax.set_xlabel("Decision threshold $\\tau$"); ax.set_ylabel("Value"); ax.legend(frameon=False, ncol=3, loc="lower left")
ax.set_ylim(0, 1.02); save(fig, "threshold")

fig, ax = plt.subplots(figsize=(W1, 2.6))
g = pd.Series(R["imp_xgb_gain"]); g = g / g.sum()
r_ = pd.Series(R["imp_rf"])
order = (g + r_).sort_values().index
y = np.arange(len(order))
ax.barh(y + .2, g[order], height=.4, color=C["xgb"], label="XGBoost (gain)")
ax.barh(y - .2, r_[order], height=.4, color=C["rf"], label="Random Forest (impurity)")
ax.set_yticks(y); ax.set_yticklabels([o.replace("_", r"\_") if False else o for o in order], fontsize=6.5, family="monospace")
ax.set_xlabel("Normalised importance"); ax.legend(frameon=False, loc="lower right"); save(fig, "importance")

fig, axs = plt.subplots(1, 2, figsize=(W1, 1.6))
for ax, t in zip(axs, (0.7, 0.9)):
    m = metrics(yte, p_ens, t); cm = np.array([[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
    ax.imshow(cm / cm.sum(1, keepdims=True), cmap="Blues", vmin=0, vmax=1)
    for i in range(2):
        for j in range(2):
            v = cm[i, j] / cm[i].sum()
            ax.text(j, i, f"{cm[i, j]:,}\n({v:.1%})", ha="center", va="center", fontsize=6.5,
                    color="white" if v > .6 else "black")
    ax.set_xticks([0, 1]); ax.set_xticklabels(["Legit", "Phish"]); ax.set_yticks([0, 1]); ax.set_yticklabels(["Legit", "Phish"])
    ax.set_title(f"$\\tau$ = {t}"); ax.set_xlabel("Predicted")
    for s in ax.spines.values(): s.set_visible(False)
axs[0].set_ylabel("Actual"); axs[1].set_yticklabels([]); fig.subplots_adjust(wspace=0.08); save(fig, "confusion")

# raw audit bar chart (shortcut evidence)
fig, ax = plt.subplots(figsize=(W1, 1.8))
cats = ["HTTPS", "Has path/query", "Starts with www."]
lv = [audit["legit"]["https"], audit["legit"]["has_path"], audit["legit"]["www"]]
pv = [audit["phish"]["https"], audit["phish"]["has_path"], audit["phish"]["www"]]
x = np.arange(3)
ax.bar(x - .2, lv, .4, color=C["rf"], label="Legitimate"); ax.bar(x + .2, pv, .4, color=C["xgb"], label="Phishing")
for i in range(3):
    ax.text(i - .2, lv[i] + .02, f"{lv[i]:.0%}", ha="center", fontsize=6.5); ax.text(i + .2, pv[i] + .02, f"{pv[i]:.0%}", ha="center", fontsize=6.5)
ax.set_xticks(x); ax.set_xticklabels(cats); ax.set_ylim(0, 1.15); ax.set_ylabel("Share of URLs")
ax.legend(frameon=False, ncol=2, loc="upper center"); save(fig, "audit")

def rec_at_fpr(p, target):
    f_, t_, _ = roc_curve(yte, p)
    return float(t_[f_ <= target].max())
R["recall_at_fpr"] = {n: {str(t): rec_at_fpr(p, t) for t in (0.01, 0.001)}
                      for n, p in [("Logistic regression (16 feat.)", p_lr), ("Char n-gram TF-IDF + LR", p_ng),
                                   ("Random Forest", p_rf), ("XGBoost", p_xgb), ("Ensemble (RF+XGB)", p_ens)]}
R["corr_rf_xgb"] = float(np.corrcoef(p_rf, p_xgb)[0, 1])
print("recall@fpr", R["recall_at_fpr"], "corr", R["corr_rf_xgb"])
json.dump(R, open(f"{OUT}/results.json", "w"), indent=1)
print(json.dumps({k: R[k] for k in ["dedup", "split", "repeated", "ablation", "groups", "policy", "brier"]}, indent=1))
